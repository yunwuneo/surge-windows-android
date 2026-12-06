import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Check, Copy, Plus, Save } from "lucide-react";
import { formatExactTime, formatRelativeTime, sanitizeInspectionText, sanitizeRemoteText, type RefreshFeedback } from "../lib/format";
import { parseModuleArguments } from "../lib/sgmodule";
import type { ExternalResourcesSnapshot, ProfileSummary } from "../types/surge";
import { ExternalResourceTable, ResourceIssueDot, ResourceRefreshButton, resourceIssueTone, RULESET_KINDS, type ExternalResourceActions } from "./ExternalResourceUi";
import { MitmHostnames } from "./MitmView";
import {
  Banner,
  Button,
  EmptyState,
  GroupedList,
  PageHeader,
  Section,
  SegmentedControl,
  Select,
  Tag,
  TextArea,
  TextField,
} from "./ui";

interface ProfilesViewProps {
  profile: ProfileSummary | null;
  profileList: string[];
  subTab: ProfilesSubTab;
  onChangeSubTab: (tab: ProfilesSubTab) => void;
  externalResources: ExternalResourcesSnapshot;
  resourceActions: ExternalResourceActions;
  manualFeedback: RefreshFeedback | null;
  onDismissFeedback: () => void;
  onOpenMitm: () => void;
  onSwitchProfile: (name: string) => Promise<void>;
  onSaveProfile: (name: string, content: string) => Promise<void>;
  onApplyModule: (moduleText: string, args: Record<string, string>) => Promise<void>;
}

export type ProfilesSubTab = "conf" | "sgmodule" | "external" | "singbox";
type ResourceFilter = "all" | "subscriptions" | "rulesets" | "scripts";

const RESOURCE_FILTERS: Array<{ value: ResourceFilter; label: string }> = [
  { value: "all", label: "全部" },
  { value: "subscriptions", label: "订阅节点" },
  { value: "rulesets", label: "规则集" },
  { value: "scripts", label: "脚本" },
];

const SAMPLE_SGMODULE = `#!name=Bilibili & AI 增强分流模块
#!desc=演示 Surge .sgmodule 参数替换 ({{{arg}}}) 与 %APPEND% 无损合并能力
#!arguments=ai_policy:AI-Suite,extra_mitm:*.biliapi.net
#!arguments-desc=ai_policy:AI 流量使用的策略组,extra_mitm:附加的 HTTPS 解密主机名

[Rule]
DOMAIN-SUFFIX,perplexity.ai,{{{ai_policy}}}
DOMAIN-SUFFIX,cursor.sh,{{{ai_policy}}}

[MITM]
hostname = %APPEND% {{{extra_mitm}}}
`;

export function ProfilesView({
  profile,
  profileList,
  subTab,
  onChangeSubTab,
  externalResources,
  resourceActions,
  manualFeedback,
  onDismissFeedback,
  onOpenMitm,
  onSwitchProfile,
  onSaveProfile,
  onApplyModule,
}: ProfilesViewProps) {
  const loadedName = profile?.name;
  const loadedContent = profile?.rawContent;
  const [draft, setDraft] = useState({ name: loadedName ?? "default.conf", content: loadedContent ?? "" });
  const lastLoaded = useRef(draft);
  const [moduleText, setModuleText] = useState(SAMPLE_SGMODULE);
  const [moduleOverrides, setModuleOverrides] = useState(new Map<string, string>());
  const [applying, setApplying] = useState(false);
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);
  const moduleArguments = useMemo(() => parseModuleArguments(moduleText), [moduleText]);

  const applyModule = async () => {
    setApplying(true);
    try {
      await onApplyModule(moduleText, Object.fromEntries(moduleOverrides));
    } finally {
      setApplying(false);
    }
  };

  useEffect(() => {
    if (loadedName === undefined || loadedContent === undefined) return;
    const previous = lastLoaded.current;
    if (previous.name === loadedName && previous.content === loadedContent) return;
    lastLoaded.current = { name: loadedName, content: loadedContent };
    setDraft((current) => {
      const changedProfile = previous.name !== loadedName;
      const pristine = current.name === previous.name && current.content === previous.content;
      return changedProfile || pristine ? { name: loadedName, content: loadedContent } : current;
    });
  }, [loadedName, loadedContent]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSaveProfile(draft.name, draft.content);
    } finally {
      setSaving(false);
    }
  };

  const handleCopyJson = async () => {
    if (!profile) return;
    await navigator.clipboard.writeText(profile.compiledSingboxJson);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const tabs: Array<{ value: ProfilesSubTab; label: React.ReactNode }> = [
    { value: "conf", label: "配置编辑" },
    { value: "sgmodule", label: <span className="tabular-nums">模块 ({profile?.parsed.appliedModules.length ?? 0})</span> },
    {
      value: "external",
      label: <><span className="tabular-nums">外部资源 ({externalResources.summary.total})</span><ResourceIssueDot tone={resourceIssueTone(externalResources.summary)} /></>,
    },
    { value: "singbox", label: "编译产物" },
  ];

  const hasDiagnostics =
    profile && (profile.parsed.diagnostics.length > 0 || profile.compilerWarnings.length > 0);

  return (
    <div className="flex h-full flex-col">
      <PageHeader
        title="配置与模块"
        subtitle="编辑 Surge .conf、合成 .sgmodule，并查看 sing-box 编译结果"
        actions={
          <>
            <SegmentedControl aria-label="配置与模块" options={tabs} value={subTab} onChange={onChangeSubTab} />
            <Select
              className="w-auto max-w-44"
              aria-label="切换配置档"
              value={profile?.name ?? "default.conf"}
              onChange={(e) => onSwitchProfile(e.target.value)}
            >
              {profileList.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </Select>
          </>
        }
      />

      <div className="flex min-h-0 flex-1 flex-col gap-4 px-7 pb-7">
        {hasDiagnostics && subTab !== "external" && (
          <Banner tone="orange" className="max-h-28 shrink-0 overflow-y-auto tabular-nums">
            <div className="space-y-1">
              {profile.parsed.diagnostics.map((d, i) => (
                <div key={`diag-${i}`} className="flex items-center gap-2">
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span>
                    [{d.section} · L{d.lineNumber}] {sanitizeRemoteText(d.message)}
                  </span>
                </div>
              ))}
              {profile.compilerWarnings.map((w, i) => (
                <div key={`warn-${i}`} className="flex items-center gap-2">
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span>{sanitizeRemoteText(w)}</span>
                </div>
              ))}
            </div>
          </Banner>
        )}

        {/* .conf editor */}
        {subTab === "conf" && (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs text-secondary">
                文件名
                <TextField
                  mono
                  className="w-56"
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                />
              </div>
              <Button
                variant="primary"
                size="md"
                onClick={handleSave}
                disabled={saving}
                icon={<Save className="size-3.5" />}
              >
                {saving ? "保存编译中…" : "保存并热重载"}
              </Button>
            </div>
            <TextArea
              className="min-h-0 flex-1"
              value={draft.content}
              onChange={(e) => setDraft({ ...draft, content: e.target.value })}
            />
          </div>
        )}

        {/* .sgmodule composer */}
        {subTab === "sgmodule" && (
          <div className="grid min-h-0 flex-1 grid-cols-[minmax(0,2fr)_minmax(260px,1fr)] gap-5">
            <div className="flex min-h-0 min-w-0 flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="min-w-0 text-xs text-secondary">
                  粘贴 Surge <code className="font-mono text-primary">.sgmodule</code>{" "}
                  内容，将在 FINAL 前插入规则并执行 %APPEND%
                </p>
                <Button
                  variant="primary"
                  size="md"
                  icon={<Plus className="size-3.5" />}
                  onClick={applyModule}
                  disabled={applying || !moduleText.trim()}
                >
                  挂载到当前配置
                </Button>
              </div>
              <TextArea
                className="min-h-0 flex-1"
                value={moduleText}
                onChange={(e) => setModuleText(e.target.value)}
              />
            </div>

            <div className="min-h-0 space-y-5 overflow-y-auto">
              <ModuleArguments metadata={moduleArguments} overrides={moduleOverrides} onChange={setModuleOverrides} />

              <Section title="已挂载模块">
                <GroupedList>
                  {profile?.parsed.appliedModules.length ? (
                    profile.parsed.appliedModules.map((m, i) => (
                      <div key={`${m.name}-${i}`} className="px-3.5 py-2">
                        <div className="text-body font-medium break-words text-label">{sanitizeInspectionText(m.name)}</div>
                        <div className="text-xs break-words text-secondary">{sanitizeInspectionText(m.desc)}</div>
                      </div>
                    ))
                  ) : (
                    <div className="px-3.5 py-3 text-xs text-secondary">
                      当前会话尚未挂载外部 .sgmodule
                    </div>
                  )}
                </GroupedList>
              </Section>

              <Section title={<span className="tabular-nums">MITM 主机名 · {profile?.parsed.mitm.hostnames.length ?? 0}</span>}
                action={<Button variant="plain" onClick={onOpenMitm}>管理 MITM</Button>}>
                <MitmHostnames hostnames={profile?.parsed.mitm.hostnames ?? []} />
              </Section>
            </div>
          </div>
        )}

        {subTab === "external" && (
          <ExternalResourcesPanel
            snapshot={externalResources}
            actions={resourceActions}
            manualFeedback={manualFeedback}
            onDismissFeedback={onDismissFeedback}
          />
        )}

        {/* Compiled sing-box JSON */}
        {subTab === "singbox" && (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs text-secondary">
                由 <code className="font-mono text-primary">surge-engine</code> 实时生成的{" "}
                <code className="font-mono text-primary">sing-box 1.12+</code> 配置
              </span>
              <Button
                onClick={handleCopyJson}
                icon={
                  copied ? (
                    <Check className="size-3.5 text-green" />
                  ) : (
                    <Copy className="size-3.5" />
                  )
                }
              >
                {copied ? "已复制" : "复制 JSON"}
              </Button>
            </div>

            <pre className="min-h-0 flex-1 overflow-auto rounded-md border border-outline bg-field p-3 font-mono text-xs leading-relaxed text-label">
              {profile?.compiledSingboxJson}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}

function ExternalResourcesPanel({ snapshot, actions, manualFeedback, onDismissFeedback }: {
  snapshot: ExternalResourcesSnapshot;
  actions: ExternalResourceActions;
  manualFeedback: RefreshFeedback | null;
  onDismissFeedback: () => void;
}) {
  const [filter, setFilter] = useState<ResourceFilter>("all");
  const { total, lastSyncAt } = snapshot.summary;
  const subscriptions = snapshot.items.filter((item) => item.kind === "policy-path");
  const ruleSets = snapshot.items.filter((item) => RULESET_KINDS.includes(item.kind));
  const scripts = snapshot.items.filter((item) => item.kind === "script");
  const showSubscriptions = (filter === "all" || filter === "subscriptions") && subscriptions.length > 0;
  const showRuleSets = (filter === "all" || filter === "rulesets") && ruleSets.length > 0;
  const showScripts = (filter === "all" || filter === "scripts") && scripts.length > 0;
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-2">
        <SegmentedControl aria-label="外部资源分类" options={RESOURCE_FILTERS} value={filter} onChange={setFilter} />
        <div className="flex items-center gap-3">
          <span className="text-xs text-secondary tabular-nums" title={lastSyncAt ? formatExactTime(lastSyncAt) : undefined}>
            {lastSyncAt ? `最近同步 ${formatRelativeTime(lastSyncAt, actions.nowMs)}` : "尚未同步"}
          </span>
          <ResourceRefreshButton
            variant="primary"
            size="sm"
            disabled={total === 0}
            syncing={actions.isAnySyncing}
            onClick={actions.refreshAll}
          >
            刷新全部
          </ResourceRefreshButton>
        </div>
      </div>
      {manualFeedback && (
        <Banner tone={manualFeedback.tone} onDismiss={onDismissFeedback} className="shrink-0 tabular-nums">
          <span role="status">{manualFeedback.message}</span>
        </Banner>
      )}
      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto">
        {total === 0 ? (
          <EmptyState
            title="当前配置没有外部资源"
            hint="可通过 policy-path、RULE-SET、DOMAIN-SET 或 script-path 引用远程资源。"
          />
        ) : (
          <>
            {showSubscriptions && (
              <Section title="节点订阅 · policy-path">
                <ExternalResourceTable items={subscriptions} actions={actions} label="节点订阅" />
              </Section>
            )}
            {showRuleSets && (
              <Section title="远程规则集 · RULE-SET / DOMAIN-SET">
                <ExternalResourceTable items={ruleSets} actions={actions} label="远程规则集" />
              </Section>
            )}
            {showScripts && (
              <Section title="远程脚本 · script-path">
                <ExternalResourceTable items={scripts} actions={actions} label="远程脚本" />
              </Section>
            )}
            {!showSubscriptions && !showRuleSets && !showScripts && (
              <EmptyState title={`当前配置没有${{ all: "外部资源", subscriptions: "节点订阅", rulesets: "远程规则集", scripts: "远程脚本" }[filter]}`} />
            )}
          </>
        )}
      </div>
    </div>
  );
}

function ModuleArguments({ metadata, overrides, onChange }: {
  metadata: ReturnType<typeof parseModuleArguments>;
  overrides: Map<string, string>;
  onChange: (values: Map<string, string>) => void;
}) {
  const [newKey, setNewKey] = useState("");
  const key = newKey.trim();
  const keys = new Set([...metadata.defaults.keys(), ...overrides.keys()]);
  const generalDescription = metadata.argumentsDesc &&
    !Array.from(metadata.descriptions.keys()).some((name) => metadata.defaults.has(name));
  const addArgument = (event: React.FormEvent) => {
    event.preventDefault();
    if (!key || keys.has(key)) return;
    const next = new Map(overrides);
    next.set(key, "");
    onChange(next);
    setNewKey("");
  };

  return (
    <Section title="参数覆写 (#!arguments)" action={
      <Button variant="plain" disabled={overrides.size === 0} onClick={() => onChange(new Map())}>恢复默认</Button>
    }>
      {generalDescription && <p className="mb-2 px-1 text-xs break-words text-secondary">{sanitizeInspectionText(metadata.argumentsDesc!)}</p>}
      <GroupedList>
        {Array.from(keys, (name, index) => {
          const overridden = overrides.has(name);
          const declared = metadata.defaults.has(name);
          const description = metadata.descriptions.get(name);
          const label = sanitizeInspectionText(name) || "空键名";
          const inputId = `module-argument-${index}`;
          return (
            <div key={name} className="space-y-1 px-3.5 py-2">
              <div className="flex items-center justify-between gap-1.5">
                <label htmlFor={inputId} className="min-w-0 truncate font-mono text-xs tabular-nums" title={label}>{label}</label>
                <Tag tone={overridden ? "accent" : "gray"}>{overridden ? "已覆写" : "默认"}</Tag>
              </div>
              {description && <p className="text-caption break-words text-secondary">{sanitizeInspectionText(description)}</p>}
              <div className="flex items-center gap-1.5">
                <TextField id={inputId} className="min-w-0 flex-1 tabular-nums" mono
                  value={overrides.get(name) ?? metadata.defaults.get(name) ?? ""}
                  onChange={(event) => {
                    const next = new Map(overrides);
                    if (event.target.value === metadata.defaults.get(name)) next.delete(name);
                    else next.set(name, event.target.value);
                    onChange(next);
                  }} />
                <Button variant="plain" disabled={!overridden} onClick={() => {
                  const next = new Map(overrides);
                  next.delete(name);
                  onChange(next);
                }}>{declared ? "重置" : "移除"}</Button>
              </div>
            </div>
          );
        })}
        <form className="flex items-center gap-1.5 px-3.5 py-2" onSubmit={addArgument}>
          <TextField mono className="min-w-0 flex-1" aria-label="自定义参数键名" placeholder="自定义参数键名"
            value={newKey} onChange={(event) => setNewKey(event.target.value)} />
          <Button type="submit" disabled={!key || keys.has(key)} icon={<Plus className="size-3" />}>添加</Button>
        </form>
      </GroupedList>
    </Section>
  );
}
