import { useEffect, useMemo, useRef, useState } from "react";
import { Copy, Download, Plus, Save, Upload } from "lucide-react";
import { formatExactTime, formatInterval, formatRelativeTime, sanitizeInspectionText, sanitizeRemoteText, sanitizeRemoteUrl, type RefreshFeedback } from "../lib/format";
import { parseModuleArguments } from "../lib/sgmodule";
import { surgeBridge } from "../lib/bridge";
import type { AppliedModuleRecord, ExternalResourcesSnapshot, ProfileSummary } from "../types/surge";
import { ExternalResourceStats, ExternalResourceTable, ResourceIssueDot, ResourceRefreshButton, resourceIssueTone, RULESET_KINDS, type ExternalResourceActions } from "./ExternalResourceUi";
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
  TextField, SearchField, Switch, useToast,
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
  onSaveProfile: (name: string, content: string) => Promise<ProfileSummary | undefined>;
  manageProfile: (action: () => Promise<ProfileSummary | string[]>, message: string) => Promise<ProfileSummary | string[] | undefined>;
  requestedProfile: string | null;
  onRequestedProfileHandled: () => void;
  active: boolean;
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

const CONFIG_SECTIONS = ["General", "Host", "Proxy", "Proxy Group", "Rule", "URL Rewrite", "MITM", "Script", "Keystore"];
const SEVERITY = {
  error: { label: "ERROR", tone: "red" },
  warning: { label: "WARN", tone: "orange" },
  info: { label: "INFO", tone: "accent" },
} as const;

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
  manageProfile,
  requestedProfile,
  onRequestedProfileHandled,
  active,
}: ProfilesViewProps) {
  const showToast = useToast();
  const loadedName = profile?.name;
  const loadedContent = profile?.rawContent;
  const [draft, setDraft] = useState({ name: loadedName ?? "default.conf", content: loadedContent ?? "" });
  const lastLoaded = useRef(draft);
  const [moduleText, setModuleText] = useState(SAMPLE_SGMODULE);
  const [moduleOverrides, setModuleOverrides] = useState(new Map<string, string>());
  const [applying, setApplying] = useState(false);
  const [saving, setSaving] = useState(false);
  const [modules, setModules] = useState<{ profile: string | undefined; records: AppliedModuleRecord[] }>();
  const profileNameRef = useRef(loadedName);
  profileNameRef.current = loadedName;
  const moduleRecords = modules?.profile === loadedName ? modules?.records ?? [] : [];
  const [moduleBusy, setModuleBusy] = useState(false);
  const [configBusy, setConfigBusy] = useState(false);
  const [confirm, setConfirm] = useState<{ label: string; run: () => void } | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [importUrl, setImportUrl] = useState("");
  const [importName, setImportName] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [cursor, setCursor] = useState({ line: 1, column: 1 });
  const editor = useRef<HTMLTextAreaElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const moduleFile = useRef<HTMLInputElement>(null);
  const reader = useRef<FileReader | null>(null);
  const moduleLoad = useRef(0);
  const lines = useMemo(() => draft.content.split(/\r?\n/), [draft.content]);
  const sections = useMemo(() => {
    const headings = new Map<string, number>();
    const seen = new Set<string>();
    lines.forEach((line, index) => {
      const heading = /^\s*\[([^\]]+)\](?:[ \t]+(?:#|;|\/\/).*)?\s*$/.exec(line)?.[1].trim();
      if (!heading) return;
      const wireguard = /^WireGuard\s+(.+)$/i.exec(heading);
      const section = wireguard ? `WireGuard ${wireguard[1]}`
        : CONFIG_SECTIONS.find((name) => name.toLowerCase() === heading.toLowerCase());
      if (!section) return;
      const key = section.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        headings.set(section, index + 1);
      }
    });
    return headings;
  }, [lines]);
  const dirty = draft.name !== (loadedName ?? "default.conf") || draft.content !== (loadedContent ?? "");
  const managed = profile?.parsed.managed;
  const deletableProfiles = profileList.filter((name) => name !== loadedName);

  const loadModules = async () => {
    const name = profileNameRef.current;
    const generation = ++moduleLoad.current;
    try {
      const next = await surgeBridge.listAppliedModules();
      if (generation === moduleLoad.current && name === profileNameRef.current) setModules({ profile: name, records: next ?? [] });
    } catch (error) {
      if (generation === moduleLoad.current && name === profileNameRef.current) showToast({ tone: "error", message: `无法读取已挂载模块 · ${sanitizeRemoteText(String(error))}` });
    }
  };

  useEffect(() => {
    if (!active || !loadedName) return;
    void loadModules();
    return () => { moduleLoad.current++; };
  }, [active, loadedName, profile?.profileRevision]);

  useEffect(() => () => reader.current?.abort(), []);
  const openModuleFile = (file?: File) => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith(".sgmodule")) {
      showToast({ tone: "warning", message: "请选择 .sgmodule 文件" });
      return;
    }
    if (file.size > 1024 * 1024) {
      showToast({ tone: "warning", message: "模块文件不能超过 1 MiB" });
      return;
    }
    reader.current?.abort();
    const next = new FileReader();
    reader.current = next;
    next.onload = () => {
      setModuleText(String(next.result ?? "").replace(/^\uFEFF/, ""));
      setModuleOverrides(new Map());
      showToast({ tone: "success", message: `已读取 ${file.name}` });
    };
    next.onerror = () => showToast({ tone: "error", message: "无法读取模块文件" });
    next.readAsText(file);
  };

  const updateModule = async (action: () => Promise<ProfileSummary>, message: string) => {
    setModuleBusy(true);
    try {
      if (await manageProfile(action, message)) await loadModules();
    } finally {
      setModuleBusy(false);
    }
  };
  const moduleArguments = useMemo(() => parseModuleArguments(moduleText), [moduleText]);

  const applyModule = async () => {
    setApplying(true);
    try {
      await onApplyModule(moduleText, Object.fromEntries(moduleOverrides));
      await loadModules();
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

  const runConfigAction = async (action: () => Promise<unknown>) => {
    setConfirm(null);
    setConfigBusy(true);
    try {
      await action();
    } finally {
      setConfigBusy(false);
    }
  };

  const guardDraft = (label: string, action: () => Promise<unknown>) => {
    const run = () => void runConfigAction(action);
    if (dirty) setConfirm({ label, run });
    else run();
  };
  const switchProfile = (name: string) => {
    if (name === loadedName) return;
    guardDraft(`放弃更改并切换到 ${name}`, () => onSwitchProfile(name));
  };
  useEffect(() => {
    if (!requestedProfile) return;
    switchProfile(requestedProfile);
    onRequestedProfileHandled();
  }, [requestedProfile]);

  const updateCursor = (target: HTMLTextAreaElement) => {
    const before = target.value.slice(0, target.selectionStart);
    setCursor({ line: before.split("\n").length, column: before.length - before.lastIndexOf("\n") });
  };
  const locateLine = (line: number, select = false) => {
    const target = editor.current;
    if (!target || line < 1) return;
    const text = target.value.split("\n");
    const index = Math.min(text.length - 1, line - 1);
    const start = text.slice(0, index).reduce((offset, current) => offset + current.length + 1, 0);
    target.focus({ preventScroll: true });
    target.setSelectionRange(start, select ? start + text[index].length : start);
    const lineHeight = parseFloat(getComputedStyle(target).lineHeight);
    target.scrollTop = Math.max(0, index * lineHeight - target.clientHeight / 3);
    target.scrollLeft = 0;
    if (gutter.current) gutter.current.scrollTop = target.scrollTop;
    updateCursor(target);
  };

  const handleSave = async () => {
    if (saving || configBusy || !draft.name.trim()) return;
    setConfirm(null);
    setSaving(true);
    try {
      const saved = await onSaveProfile(draft.name, draft.content);
      if (saved) setDraft({ name: saved.name, content: saved.rawContent });
    } finally {
      setSaving(false);
    }
  };
  const importProfile = (event: React.FormEvent) => {
    event.preventDefault();
    const input = importUrl.trim();
    try {
      const url = new URL(input);
      if (url.protocol !== "https:" || !url.hostname || url.username || url.password) throw new Error();
    } catch {
      showToast({ tone: "warning", message: "请输入有效的 HTTPS 配置链接" });
      return;
    }
    guardDraft("放弃更改并导入", async () => {
      const result = await manageProfile(() => surgeBridge.importProfileFromUrl(input, importName.trim() || null), "已导入配置");
      if (result && !Array.isArray(result)) {
        setDraft({ name: result.name, content: result.rawContent });
        setImportOpen(false);
        setImportUrl("");
        setImportName("");
      }
    });
  };
  const updateManaged = () => guardDraft("放弃更改并更新", async () => {
    const result = await manageProfile(surgeBridge.updateManagedProfile, "已更新托管配置");
    if (result && !Array.isArray(result)) setDraft({ name: result.name, content: result.rawContent });
  });

  const tabs: Array<{ value: ProfilesSubTab; label: React.ReactNode }> = [
    { value: "conf", label: "配置编辑" },
    { value: "sgmodule", label: <span className="tabular-nums">模块 ({modules?.profile === loadedName ? moduleRecords.length : profile?.parsed.appliedModules.length ?? 0})</span> },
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
        actions={<div className="shrink-0 whitespace-nowrap"><SegmentedControl aria-label="配置与模块" options={tabs} value={subTab} onChange={onChangeSubTab} /></div>}
      />

      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 px-7 pb-7">
        {hasDiagnostics && subTab !== "external" && (
          <Banner tone={profile.parsed.diagnostics.some(({ severity }) => severity === "error") ? "red" : "orange"} className="max-h-28 shrink-0 overflow-y-auto tabular-nums">
            <div className="space-y-1">
              {profile.parsed.diagnostics.map((d, i) => (
                <button key={`diag-${i}`} type="button" className="flex w-full items-center gap-2 rounded text-left enabled:hover:underline"
                  disabled={d.lineNumber <= 0 || d.section.startsWith("module:")} onClick={() => {
                    if (subTab !== "conf") {
                      onChangeSubTab("conf");
                      requestAnimationFrame(() => locateLine(d.lineNumber, true));
                    } else locateLine(d.lineNumber, true);
                  }}>
                  <Tag tone={SEVERITY[d.severity].tone} mono>{SEVERITY[d.severity].label}</Tag>
                  <span>[{d.section} · L{d.lineNumber}] {sanitizeRemoteText(d.message)}</span>
                </button>
              ))}
              {profile.compilerWarnings.map((w, i) => (
                <div key={`warn-${i}`} className="flex items-center gap-2">
                  <Tag tone="orange" mono>WARN</Tag>
                  <span>{sanitizeRemoteText(w)}</span>
                </div>
              ))}
            </div>
          </Banner>
        )}

        {subTab === "conf" && (
          <div className="flex min-h-0 flex-1 flex-col gap-2.5 overflow-y-auto">
            <div className="flex flex-wrap items-center gap-2">
              <Select className="w-auto max-w-48" aria-label="切换配置档" disabled={configBusy || saving}
                value={loadedName ?? "default.conf"} onChange={(e) => switchProfile(e.target.value)}>
                {profileList.map((name) => <option key={name}>{name}</option>)}
              </Select>
              <label className="flex items-center gap-1.5 text-xs text-secondary">文件名
                <TextField mono className="w-32" value={draft.name} disabled={configBusy || saving}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
              </label>
              <Button size="md" aria-expanded={importOpen} disabled={configBusy || saving} onClick={() => { setImportOpen(!importOpen); setDeleteTarget(null); }}>从 URL 导入</Button>
              {profileList.length > 1 && loadedName && <Button size="md" variant="plain" aria-expanded={deleteTarget !== null} disabled={configBusy || saving}
                onClick={() => { setDeleteTarget(deleteTarget === null ? deletableProfiles[0] ?? null : null); setImportOpen(false); }}>删除</Button>}
              <div className="ml-auto flex flex-wrap items-center gap-2">
                {dirty && <>
                  <Tag tone="orange">未保存</Tag>
                  <Button size="md" variant="plain" disabled={configBusy || saving} onClick={() => { setConfirm(null); setDraft(lastLoaded.current); }}>放弃更改</Button>
                </>}
                <Button data-save-profile variant="primary" size="md" onClick={() => void handleSave()}
                  disabled={saving || configBusy || !draft.name.trim()} icon={<Save className="size-3.5" />}>
                  {saving ? "保存编译中…" : "保存并热重载"}
                </Button>
              </div>
            </div>
            {managed && <div className="flex flex-wrap items-center gap-2 rounded-lg border border-outline bg-surface-subtle px-3 py-2 text-xs">
              <Tag tone="accent">托管配置</Tag>
              <span className="min-w-20 flex-1 truncate font-mono text-secondary" title={sanitizeRemoteUrl(managed.url)}>{sanitizeRemoteUrl(managed.url)}</span>
              <span className="text-secondary">{formatInterval(managed.intervalSecs)}</span>
              <Button size="md" disabled={configBusy || saving} onClick={updateManaged}>更新托管配置</Button>
            </div>}
            {importOpen && <form onSubmit={importProfile} className="flex flex-wrap items-center gap-2 rounded-lg border border-outline bg-surface-subtle p-2">
              <TextField className="min-w-44 flex-1" type="url" required placeholder="HTTPS 订阅 URL" aria-label="HTTPS 订阅 URL"
                value={importUrl} onChange={(e) => setImportUrl(e.target.value)} />
              <TextField className="w-36" placeholder="文件名（可选）" aria-label="导入文件名" value={importName} onChange={(e) => setImportName(e.target.value)} />
              <Button size="md" type="submit" variant="primary" disabled={configBusy || saving}>导入配置</Button>
              <Button size="md" variant="plain" onClick={() => { setImportOpen(false); setConfirm(null); }}>取消</Button>
            </form>}
            {deleteTarget !== null && deletableProfiles.includes(deleteTarget) && <div className="flex flex-wrap items-center gap-2 rounded-lg border border-outline bg-surface-subtle p-2 text-xs">
              <span className="text-red-fg">删除配置文件</span>
              <Select className="w-auto max-w-48" aria-label="要删除的配置" value={deleteTarget} disabled={configBusy}
                onChange={(e) => setDeleteTarget(e.target.value)}>
                {deletableProfiles.map((name) => <option key={name}>{name}</option>)}
              </Select>
              <Button size="md" variant="destructive" disabled={configBusy || saving} onClick={() => void runConfigAction(async () => {
                if (await manageProfile(() => surgeBridge.deleteProfile(deleteTarget), "已删除配置")) setDeleteTarget(null);
              })}>确认删除</Button>
              <Button size="md" variant="plain" onClick={() => { setDeleteTarget(null); setConfirm(null); }}>取消</Button>
            </div>}
            {confirm && <Banner tone="orange">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>当前配置有未保存的更改</span>
                <div className="flex gap-2">
                  <Button variant="plain" onClick={() => setConfirm(null)}>取消</Button>
                  <Button variant="destructive" onClick={confirm.run} disabled={configBusy || saving}>{confirm.label}</Button>
                </div>
              </div>
            </Banner>}
            {sections.size > 0 && <nav className="flex flex-wrap gap-1" aria-label="配置段落">
              {[...sections].map(([name, line]) => <Button key={name} pill className="font-mono" onClick={() => locateLine(line)}>{name}</Button>)}
            </nav>}
            <div className="flex min-h-36 flex-1 overflow-hidden rounded-md border border-outline bg-field focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/20">
              <div ref={gutter} aria-hidden="true" className="shrink-0 overflow-hidden border-r border-separator bg-surface-subtle px-2 py-3 text-right font-mono text-xs leading-[20px] text-tertiary select-none tabular-nums">
                {lines.map((_, index) => <div key={index}>{index + 1}</div>)}
                <div className="h-5" />
              </div>
              <textarea ref={editor} aria-label="Surge 配置编辑器" className="min-w-0 flex-1 resize-none bg-transparent p-3 font-mono text-xs leading-[20px] outline-none tabular-nums"
                value={draft.content} disabled={saving || configBusy} spellCheck={false} wrap="off"
                onScroll={(e) => { if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop; }}
                onSelect={(e) => updateCursor(e.currentTarget)}
                onChange={(e) => { setDraft({ ...draft, content: e.target.value }); updateCursor(e.currentTarget); }} />
            </div>
            <div className="flex flex-wrap justify-between gap-x-3 text-caption text-secondary tabular-nums">
              <span>{lines.length} 行 · {draft.content.length} 字符</span><span>行:列 {cursor.line}:{cursor.column} · Ctrl+S 保存</span>
            </div>
          </div>
        )}

        {/* .sgmodule composer */}
        {subTab === "sgmodule" && (
          <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 overflow-y-auto lg:grid-cols-[minmax(0,2fr)_minmax(260px,1fr)] lg:overflow-hidden">
            <div className="flex min-h-64 min-w-0 flex-col gap-3 lg:min-h-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="min-w-0 text-xs text-secondary">
                  粘贴 Surge <code className="font-mono text-primary">.sgmodule</code>{" "}
                  内容，将在 FINAL 前插入规则并执行 %APPEND%
                </p>
                <input ref={moduleFile} type="file" accept=".sgmodule" hidden onChange={(e) => {
                  openModuleFile(e.target.files?.[0]);
                  e.target.value = "";
                }} />
                <div className="flex flex-wrap items-center gap-2">
                <Button size="md" onClick={() => moduleFile.current?.click()} icon={<Upload className="size-3.5" />}>选择 .sgmodule</Button>
                <Button
                  variant="primary"
                  size="md"
                  icon={<Plus className="size-3.5" />}
                  onClick={applyModule}
                  disabled={applying || moduleBusy || !moduleText.trim()}
                >
                  挂载到当前配置
                </Button>
                </div>
              </div>
              <TextArea aria-label="模块内容，支持拖入 .sgmodule 文件"
                onDragOver={(e) => { if (e.dataTransfer.types.includes("Files")) e.preventDefault(); }}
                onDrop={(e) => {
                  if (e.dataTransfer.files.length) { e.preventDefault(); openModuleFile(e.dataTransfer.files[0]); }
                }}
                className="min-h-0 flex-1"
                value={moduleText}
                onChange={(e) => setModuleText(e.target.value)}
              />
            </div>

            <div className="min-h-0 space-y-5 lg:overflow-y-auto">
              <ModuleArguments metadata={moduleArguments} overrides={moduleOverrides} onChange={setModuleOverrides} />

              <Section title="已挂载模块">
                <GroupedList>
                  {moduleRecords.length ? moduleRecords.map((module) => (
                    <div key={module.id} className="space-y-1.5 px-3.5 py-2">
                      <div className="flex items-center gap-2">
                        <span className="min-w-0 flex-1 break-words font-medium">{sanitizeInspectionText(module.name)}</span>
                        <Switch label={`启用 ${sanitizeInspectionText(module.name)}`} checked={module.enabled} disabled={applying || moduleBusy}
                          onChange={() => void updateModule(() => surgeBridge.toggleAppliedModule(module.id, !module.enabled), module.enabled ? "已停用模块" : "已启用模块")} />
                        <Button variant="plain" disabled={applying || moduleBusy} onClick={() => void updateModule(() => surgeBridge.removeAppliedModule(module.id), "已移除模块")}>移除</Button>
                      </div>
                      {module.desc && <p className="text-xs break-words text-secondary">{sanitizeInspectionText(module.desc)}</p>}
                      {Object.keys(module.args).length > 0 && <details className="text-caption text-secondary">
                        <summary className="cursor-pointer">查看覆写参数</summary>
                        <dl className="mt-1 space-y-1 font-mono">
                          {Object.entries(module.args).map(([key, value]) => (
                            <div key={key} className="flex flex-wrap gap-x-2 break-all">
                              <dt>{sanitizeInspectionText(key)}</dt><dd>{sanitizeInspectionText(value)}</dd>
                            </div>
                          ))}
                        </dl>
                      </details>}
                    </div>
                  )) : profile?.parsed.appliedModules.length ? (
                    profile.parsed.appliedModules.map((m, i) => (
                      <div key={`${m.name}-${i}`} className="px-3.5 py-2">
                        <div className="text-body font-medium break-words text-label">{sanitizeInspectionText(m.name)}</div>
                        <div className="text-xs break-words text-secondary">{sanitizeInspectionText(m.desc)}</div>
                      </div>
                    ))
                  ) : (
                    <div className="px-3.5 py-3 text-xs text-secondary">
                      当前配置尚未挂载外部 .sgmodule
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

        {subTab === "singbox" && <CompiledJson json={profile?.compiledSingboxJson ?? ""} />}
      </div>
    </div>
  );
}

function CompiledJson({ json }: { json: string }) {
  const showToast = useToast();
  const [query, setQuery] = useState("");
  const keyword = query.trim();
  const bytes = useMemo(() => new TextEncoder().encode(json).length, [json]);
  const pieces = useMemo(() => {
    if (!keyword) return [json];
    const escaped = keyword.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return json.split(new RegExp(`(${escaped})`, "giu"));
  }, [json, keyword]);
  const handleCopyJson = async () => {
    try {
      await navigator.clipboard.writeText(json);
      showToast({ tone: "success", message: "已复制编译产物 JSON" });
    } catch {
      showToast({ tone: "error", message: "无法复制 JSON" });
    }
  };
  const download = () => {
    try {
      const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
      const link = document.createElement("a");
      link.href = url;
      link.download = "sing-box.json";
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast({ tone: "success", message: "已导出编译产物 JSON" });
    } catch {
      showToast({ tone: "error", message: "无法导出 JSON" });
    }
  };
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-secondary tabular-nums">{(bytes / 1024).toFixed(1)} KB</span>
        <SearchField className="min-w-36 flex-1" value={query} onChange={setQuery} placeholder="搜索 JSON" />
        {keyword && <span role="status" className="text-xs text-secondary tabular-nums">{(pieces.length - 1) / 2} 处匹配</span>}
        <Button onClick={handleCopyJson} disabled={!json} icon={<Copy className="size-3.5" />}>复制 JSON</Button>
        <Button onClick={download} disabled={!json} icon={<Download className="size-3.5" />}>导出 .json</Button>
      </div>
      <pre className="min-h-0 flex-1 overflow-auto rounded-md border border-outline bg-field p-3 font-mono text-xs leading-relaxed text-label">
        {pieces.map((piece, index) => index % 2 === 0 ? piece : <mark key={index} className="rounded-sm bg-orange/25 text-label">{piece}</mark>)}
      </pre>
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
      <ExternalResourceStats summary={snapshot.summary} />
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
