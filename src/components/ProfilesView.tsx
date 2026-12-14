import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, Download, FileUp, Loader2, Plus, Save, Upload, WrapText } from "lucide-react";
import { isTauriRuntime, surgeBridge } from "../lib/bridge";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import { downloadText } from "../lib/download";
import { draftStore } from "../lib/draftStore";
import {
  formatExactTime,
  formatInterval,
  formatRelativeTime,
  sanitizeInspectionText,
  sanitizeRemoteText,
  sanitizeRemoteUrl,
  type RefreshFeedback,
} from "../lib/format";
import { parseModuleArguments } from "../lib/sgmodule";
import { useBreakpoint, useVisualViewportKeyboard } from "../lib/viewport";
import type { ValidateProfileResult } from "../types/server";
import type { AppliedModuleRecord, ExternalResourcesSnapshot, ProfileSummary } from "../types/surge";
import {
  ExternalResourceStats,
  ExternalResourceTable,
  ResourceIssueDot,
  ResourceRefreshButton,
  resourceIssueTone,
  RULESET_KINDS,
  type ExternalResourceActions,
} from "./ExternalResourceUi";
import { MitmHostnames } from "./MitmView";
import {
  Banner,
  Button,
  EmptyState,
  GroupedList,
  PageHeader,
  SearchField,
  Section,
  SegmentedControl,
  Select,
  Switch,
  Tag,
  TextArea,
  TextField,
  useToast,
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
  onSwitchProfile: (name: string, expectedRevision?: number) => Promise<ProfileSummary | undefined>;
  onSaveProfile: (name: string, content: string, expectedRevision?: number) => Promise<ProfileSummary | undefined>;
  manageProfile: (
    action: () => Promise<ProfileSummary | string[]>,
    message: string,
    conflictTitle?: string
  ) => Promise<ProfileSummary | string[] | undefined>;
  requestedProfile: string | null;
  onRequestedProfileHandled: () => void;
  active: boolean;
  writeDisabled?: boolean;
  conflictRevisionHint?: { revision: number; nonce: number } | null;
  reloadServerDraftNonce?: number;
  onApplyModule: (moduleText: string, args: Record<string, string>, expectedRevision?: number) => Promise<void>;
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
  writeDisabled = false,
  conflictRevisionHint = null,
  reloadServerDraftNonce = 0,
}: ProfilesViewProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const bp = useBreakpoint();
  const { keyboardOpen } = useVisualViewportKeyboard();
  const showToast = useToast();

  const loadedName = profile?.name;
  const loadedContent = profile?.rawContent;
  const loadedRevision = profile?.profileRevision ?? 0;

  const [draft, setDraft] = useState({ name: loadedName ?? "default.conf", content: loadedContent ?? "" });
  const [baseRevision, setBaseRevision] = useState(loadedRevision);
  const [conflictBannerRev, setConflictBannerRev] = useState<number | null>(null);
  const [remoteChangedNotice, setRemoteChangedNotice] = useState<{ name: string; revision: number } | null>(null);
  const [editorFocused, setEditorFocused] = useState(false);
  const lastLoaded = useRef(draft);
  const [wordWrap, setWordWrap] = useState(() => bp === "mobile");
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState<ValidateProfileResult | null>(null);

  const [moduleText, setModuleText] = useState(SAMPLE_SGMODULE);
  const [moduleOverrides, setModuleOverrides] = useState(new Map<string, string>());
  const [applying, setApplying] = useState(false);
  const [saving, setSaving] = useState(false);
  const [modules, setModules] = useState<{ profile: string | undefined; revision: number; records: AppliedModuleRecord[] }>();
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
  const confFileInput = useRef<HTMLInputElement>(null);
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
      const section = wireguard
        ? `WireGuard ${wireguard[1]}`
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

  // Sync draft with global memory draftStore for 401 reauth preservation & offline export
  useEffect(() => {
    if (dirty) {
      draftStore.set({
        key: "profile",
        label: `配置 ${draft.name}`,
        filename: draft.name,
        content: draft.content,
        baseRevision,
      });
    } else {
      draftStore.clear("profile");
    }
  }, [baseRevision, dirty, draft.content, draft.name]);

  useEffect(() => () => draftStore.clear("profile"), []);

  // Sync conflict resolution hints from App.tsx
  useEffect(() => {
    if (!conflictRevisionHint) return;
    setBaseRevision(conflictRevisionHint.revision);
    if (dirty) {
      setConflictBannerRev(conflictRevisionHint.revision);
    }
    setRemoteChangedNotice(null);
  }, [conflictRevisionHint]);

  const lastReloadNonce = useRef(reloadServerDraftNonce);
  useEffect(() => {
    if (reloadServerDraftNonce === lastReloadNonce.current) return;
    lastReloadNonce.current = reloadServerDraftNonce;
    if (loadedName !== undefined && loadedContent !== undefined) {
      lastLoaded.current = { name: loadedName, content: loadedContent };
      setDraft({ name: loadedName, content: loadedContent });
      setBaseRevision(loadedRevision);
      setConflictBannerRev(null);
      setRemoteChangedNotice(null);
      setValidationResult(null);
    }
  }, [loadedContent, loadedName, loadedRevision, reloadServerDraftNonce]);

  const loadModules = async () => {
    const name = profileNameRef.current;
    const rev = profile?.profileRevision ?? baseRevision;
    const generation = ++moduleLoad.current;
    try {
      const next = await surgeBridge.listAppliedModules();
      if (generation === moduleLoad.current && name === profileNameRef.current) {
        setModules({ profile: name, revision: rev, records: next ?? [] });
      }
    } catch (error) {
      if (generation === moduleLoad.current && name === profileNameRef.current) {
        showToast({ tone: "error", message: `无法读取已挂载模块 · ${sanitizeRemoteText(String(error))}` });
      }
    }
  };

  useEffect(() => {
    if (!active || !loadedName) return;
    void loadModules();
    return () => {
      moduleLoad.current++;
    };
  }, [active, loadedName, profile?.profileRevision]);

  useEffect(() => () => reader.current?.abort(), []);

  const openConfFile = (file?: File) => {
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) {
      showToast({ tone: "warning", message: "配置文件不能超过 4 MiB" });
      return;
    }
    reader.current?.abort();
    const next = new FileReader();
    reader.current = next;
    next.onload = () => {
      const content = String(next.result ?? "").replace(/^\uFEFF/, "");
      const safeName = file.name.endsWith(".conf") ? file.name : `${file.name.replace(/\.[^.]+$/, "")}.conf`;
      setDraft({ name: safeName, content });
      setValidationResult(null);
      showToast({ tone: "success", message: `已载入本地文件 ${file.name}（尚未保存，可先点击校验预览）` });
    };
    next.onerror = () => showToast({ tone: "error", message: "无法读取本地配置文件" });
    next.readAsText(file);
  };

  const handleExportConf = async () => {
    try {
      if (!dirty && !isTauriRuntime() && loadedName) {
        const filename = await surgeBridge.exportProfileConf(loadedName);
        showToast({ tone: "success", message: `已下载配置 ${filename}` });
        return;
      }
      const filename = draft.name.endsWith(".conf") ? draft.name : `${draft.name || "surge"}.conf`;
      downloadText(filename, draft.content, "text/plain;charset=utf-8");
      showToast({ tone: "success", message: `已导出 ${filename}` });
    } catch (error) {
      showToast({ tone: "error", message: `导出失败 · ${sanitizeRemoteText(String(error))}` });
    }
  };

  const handleValidate = async () => {
    if (validating || writeDisabled) return;
    if (isTauriRuntime()) {
      showToast({ tone: "info", message: "桌面端将在保存并热重载时自动校验并展示诊断" });
      return;
    }
    setValidating(true);
    try {
      const res = await surgeBridge.validateProfile(draft.content);
      setValidationResult(res);
      if (res.valid && res.warnings.length === 0 && res.compatibilityIssues.length === 0) {
        showToast({ tone: "success", message: "配置干跑校验通过，未发现错误或降级警告" });
      } else if (!res.valid) {
        showToast({ tone: "error", message: `校验发现 ${res.errors.length} 项阻断错误，已阻止应用` });
      } else {
        showToast({
          tone: "warning",
          message: `校验通过，包含 ${res.warnings.length + res.compatibilityIssues.length} 项兼容/降级提示`,
        });
      }
    } catch (error) {
      showToast({ tone: "error", message: `校验请求失败 · ${sanitizeRemoteText(String(error))}` });
    } finally {
      setValidating(false);
    }
  };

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

  const updateModule = async (action: () => Promise<ProfileSummary>, message: string, conflictTitle?: string) => {
    setModuleBusy(true);
    try {
      if (await manageProfile(action, message, conflictTitle)) await loadModules();
    } finally {
      setModuleBusy(false);
    }
  };
  const moduleArguments = useMemo(() => parseModuleArguments(moduleText), [moduleText]);

  const applyModule = async () => {
    setApplying(true);
    try {
      await onApplyModule(moduleText, Object.fromEntries(moduleOverrides), modules?.revision ?? profile?.profileRevision ?? baseRevision);
      await loadModules();
    } finally {
      setApplying(false);
    }
  };

  useEffect(() => {
    if (loadedName === undefined || loadedContent === undefined) return;
    const previous = lastLoaded.current;
    if (previous.name === loadedName && previous.content === loadedContent) {
      if (!dirty) {
        setBaseRevision(loadedRevision);
        setRemoteChangedNotice(null);
      }
      return;
    }
    lastLoaded.current = { name: loadedName, content: loadedContent };
    setDraft((current) => {
      const pristine = current.name === previous.name && current.content === previous.content;
      if (pristine) {
        setBaseRevision(loadedRevision);
        setConflictBannerRev(null);
        setRemoteChangedNotice(null);
        return { name: loadedName, content: loadedContent };
      }
      // Never silently overwrite an unsaved draft even if another session switched active profiles!
      setRemoteChangedNotice({ name: loadedName, revision: loadedRevision });
      return current;
    });
  }, [dirty, loadedContent, loadedName, loadedRevision]);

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
    guardDraft(`放弃更改并切换到 ${name}`, async () => {
      const summary = await onSwitchProfile(name, baseRevision);
      if (summary) {
        lastLoaded.current = { name: summary.name, content: summary.rawContent };
        setDraft({ name: summary.name, content: summary.rawContent });
        setBaseRevision(summary.profileRevision ?? loadedRevision);
        setConflictBannerRev(null);
        setRemoteChangedNotice(null);
        setValidationResult(null);
      }
    });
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
    if (saving || configBusy || writeDisabled || !draft.name.trim()) return;
    setConfirm(null);
    setSaving(true);
    try {
      const saved = await onSaveProfile(draft.name, draft.content, baseRevision);
      if (saved) {
        lastLoaded.current = { name: saved.name, content: saved.rawContent };
        setDraft({ name: saved.name, content: saved.rawContent });
        setBaseRevision(saved.profileRevision);
        setConflictBannerRev(null);
        setRemoteChangedNotice(null);
        setValidationResult(null);
      }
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
      const result = await manageProfile(
        () => surgeBridge.importProfileFromUrl(input, importName.trim() || null, baseRevision),
        "已导入配置",
        "从 URL 导入配置时检测到版本冲突"
      );
      if (result && !Array.isArray(result)) {
        lastLoaded.current = { name: result.name, content: result.rawContent };
        setDraft({ name: result.name, content: result.rawContent });
        setBaseRevision(result.profileRevision);
        setConflictBannerRev(null);
        setRemoteChangedNotice(null);
        setValidationResult(null);
        setImportOpen(false);
        setImportUrl("");
        setImportName("");
      }
    });
  };

  const updateManaged = () =>
    guardDraft("放弃更改并更新", async () => {
      const result = await manageProfile(
        () => surgeBridge.updateManagedProfile(baseRevision),
        "已更新托管配置",
        "更新托管配置时检测到版本冲突"
      );
      if (result && !Array.isArray(result)) {
        lastLoaded.current = { name: result.name, content: result.rawContent };
        setDraft({ name: result.name, content: result.rawContent });
        setBaseRevision(result.profileRevision);
        setConflictBannerRev(null);
        setRemoteChangedNotice(null);
        setValidationResult(null);
      }
    });

  const tabs: Array<{ value: ProfilesSubTab; label: React.ReactNode }> = [
    { value: "conf", label: "配置编辑" },
    {
      value: "sgmodule",
      label: <span className="tabular-nums">模块 ({modules?.profile === loadedName ? moduleRecords.length : profile?.parsed.appliedModules.length ?? 0})</span>,
    },
    {
      value: "external",
      label: (
        <>
          <span className="tabular-nums">外部资源 ({externalResources.summary.total})</span>
          <ResourceIssueDot tone={resourceIssueTone(externalResources.summary)} />
        </>
      ),
    },
    { value: "singbox", label: "编译产物" },
  ];

  const hasDiagnostics =
    profile &&
    (profile.parsed.diagnostics.length > 0 ||
      profile.compilerWarnings.length > 0 ||
      (profile.compatibilityIssues?.length ?? 0) > 0);
  const actionsDisabled = configBusy || saving || writeDisabled;
  // Only collapse non-essential chrome when the code <textarea> itself is focused on mobile with keyboard open.
  // Never unmount filename input, URL import form, validation results, or conflict banners!
  const collapseForCodeEditor = bp === "mobile" && keyboardOpen && editorFocused;

  return (
    <div className="flex h-full flex-col">
      {!collapseForCodeEditor && (
        <PageHeader
          title="配置与模块"
          subtitle="编辑 Surge .conf、合成 .sgmodule，并查看 sing-box 编译结果"
          actions={<SegmentedControl scrollable aria-label="配置与模块" options={tabs} value={subTab} onChange={onChangeSubTab} />}
        />
      )}

      <div
        className={`flex min-h-0 min-w-0 flex-1 flex-col gap-2.5 px-4 pb-3 md:gap-3 md:px-5 md:pb-6 lg:px-7 lg:pb-7 ${
          subTab === "conf" ? "max-md:pb-0" : ""
        } ${collapseForCodeEditor ? "max-md:pt-2" : ""}`}
      >
        {/* Existing profile parse diagnostics, compiler warnings & compatibility issues */}
        {hasDiagnostics && subTab !== "external" && !collapseForCodeEditor && (
          <Banner
            tone={
              profile.parsed.diagnostics.some(({ severity }) => severity === "error") ||
              (profile.compatibilityIssues?.some(({ severity }) => severity === "error") ?? false)
                ? "red"
                : "orange"
            }
            className="max-h-32 shrink-0 overflow-y-auto tabular-nums"
          >
            <div className="space-y-1">
              {profile.parsed.diagnostics.map((d, i) => (
                <button
                  key={`diag-${i}`}
                  type="button"
                  className="flex w-full items-center gap-2 rounded py-0.5 text-left enabled:hover:underline max-md:min-h-11"
                  disabled={d.lineNumber <= 0 || d.section.startsWith("module:")}
                  onClick={() => {
                    if (subTab !== "conf") {
                      onChangeSubTab("conf");
                      requestAnimationFrame(() => locateLine(d.lineNumber, true));
                    } else locateLine(d.lineNumber, true);
                  }}
                >
                  <Tag tone={SEVERITY[d.severity].tone} mono>{SEVERITY[d.severity].label}</Tag>
                  <span className="break-all">[{d.section} · L{d.lineNumber}] {sanitizeRemoteText(d.message)}</span>
                </button>
              ))}
              {(profile.compatibilityIssues ?? []).map((issue, i) => (
                <button
                  key={`compat-${i}`}
                  type="button"
                  disabled={issue.lineNumber <= 0}
                  onClick={() => {
                    if (subTab !== "conf") {
                      onChangeSubTab("conf");
                      requestAnimationFrame(() => locateLine(issue.lineNumber, true));
                    } else locateLine(issue.lineNumber, true);
                  }}
                  className="flex w-full items-center gap-2 rounded py-0.5 text-left enabled:hover:underline max-md:min-h-11"
                >
                  <Tag tone={issue.severity === "error" ? "red" : "orange"} mono>
                    {issue.kind.toUpperCase()}
                  </Tag>
                  <span className="break-all">
                    [{sanitizeRemoteText(issue.section)}
                    {issue.lineNumber > 0 ? ` · L${issue.lineNumber}` : ""}
                    {issue.source ? ` · ${sanitizeRemoteText(issue.source)}` : ""}]{" "}
                    {sanitizeRemoteText(issue.message)}
                  </span>
                </button>
              ))}
              {profile.compilerWarnings.map((w, i) => (
                <div key={`warn-${i}`} className="flex items-center gap-2">
                  <Tag tone="orange" mono>WARN</Tag>
                  <span className="break-all">{sanitizeRemoteText(w)}</span>
                </div>
              ))}
            </div>
          </Banner>
        )}

        {subTab === "conf" && (
          <div className="flex min-h-0 flex-1 flex-col">
            <div className={`flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto overscroll-contain pb-2 md:pb-0 ${keyboardOpen ? "" : "md:overflow-visible"}`}>
            {/* Hidden file input for local .conf import */}
            <input
              ref={confFileInput}
              type="file"
              accept=".conf,.ini,.txt"
              hidden
              onChange={(e) => {
                openConfFile(e.target.files?.[0]);
                e.target.value = "";
              }}
            />

            {/* Top toolbar — collapsed ONLY when the code <textarea> itself is focused on mobile */}
            {!collapseForCodeEditor && (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    className="w-auto max-w-48 max-md:flex-1"
                    aria-label="切换配置档"
                    disabled={actionsDisabled}
                    value={loadedName ?? "default.conf"}
                    onChange={(e) => switchProfile(e.target.value)}
                  >
                    {profileList.map((name) => (
                      <option key={name}>{name}</option>
                    ))}
                  </Select>
                  <label className="flex items-center gap-1.5 text-xs text-secondary max-md:flex-1">
                    <span className="shrink-0">文件名</span>
                    <TextField
                      mono
                      className="w-32 max-md:min-w-0 max-md:flex-1"
                      value={draft.name}
                      disabled={actionsDisabled}
                      onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                    />
                  </label>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="md"
                      disabled={actionsDisabled}
                      onClick={() => confFileInput.current?.click()}
                      icon={<FileUp className="size-3.5" />}
                    >
                      本地导入
                    </Button>
                    <Button
                      size="md"
                      aria-expanded={importOpen}
                      disabled={actionsDisabled}
                      onClick={() => {
                        setImportOpen(!importOpen);
                        setDeleteTarget(null);
                      }}
                    >
                      URL 导入
                    </Button>
                    <Button size="md" onClick={() => void handleExportConf()} icon={<Download className="size-3.5" />}>
                      导出
                    </Button>
                    {profileList.length > 1 && loadedName && (
                      <Button
                        size="md"
                        variant="plain"
                        aria-expanded={deleteTarget !== null}
                        disabled={actionsDisabled}
                        onClick={() => {
                          setDeleteTarget(deleteTarget === null ? deletableProfiles[0] ?? null : null);
                          setImportOpen(false);
                        }}
                      >
                        删除
                      </Button>
                    )}
                  </div>

                  {/* Desktop right-aligned save/validate bar */}
                  <div className="ml-auto hidden flex-wrap items-center gap-2 md:flex">
                    {dirty && (
                      <>
                        <Tag tone="orange">未保存</Tag>
                        <Button
                          size="md"
                          variant="plain"
                          disabled={actionsDisabled}
                          onClick={() => {
                            setConfirm(null);
                            setDraft(lastLoaded.current);
                            setBaseRevision(loadedRevision);
                            setConflictBannerRev(null);
                            setRemoteChangedNotice(null);
                            setValidationResult(null);
                          }}
                        >
                          放弃更改
                        </Button>
                      </>
                    )}
                    {isLinux && (
                      <Button
                        size="md"
                        disabled={validating || actionsDisabled}
                        onClick={() => void handleValidate()}
                        icon={validating ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <CheckCircle2 className="size-3.5" />}
                      >
                        校验预览
                      </Button>
                    )}
                    <Button
                      data-save-profile
                      variant="primary"
                      size="md"
                      onClick={() => void handleSave()}
                      disabled={actionsDisabled || !draft.name.trim()}
                      icon={<Save className="size-3.5" />}
                    >
                      {saving ? "保存编译中…" : "保存并热重载"}
                    </Button>
                  </div>
                </div>

                {managed && (
                  <div className="flex flex-wrap items-center gap-2 rounded-lg border border-outline bg-surface-subtle px-3 py-2 text-xs">
                    <Tag tone="accent">托管配置</Tag>
                    <span className="min-w-20 flex-1 truncate font-mono text-secondary" title={sanitizeRemoteUrl(managed.url)}>
                      {sanitizeRemoteUrl(managed.url)}
                    </span>
                    <span className="text-secondary">{formatInterval(managed.intervalSecs)}</span>
                    <Button size="md" disabled={actionsDisabled} onClick={updateManaged}>
                      更新托管配置
                    </Button>
                  </div>
                )}
              </>
            )}

            {/* Always keep interactive forms, conflict banners, and validation previews mounted regardless of soft keyboard! */}
            {importOpen && (
              <form onSubmit={importProfile} className="space-y-2 rounded-lg border border-outline bg-surface-subtle p-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <TextField
                    className="min-w-44 flex-1"
                    type="url"
                    required
                    placeholder="HTTPS 订阅 URL"
                    aria-label="HTTPS 订阅 URL"
                    value={importUrl}
                    onChange={(e) => setImportUrl(e.target.value)}
                  />
                  <TextField
                    className="w-36 max-md:w-full"
                    placeholder="文件名（可选）"
                    aria-label="导入文件名"
                    value={importName}
                    onChange={(e) => setImportName(e.target.value)}
                  />
                  <Button size="md" type="submit" variant="primary" disabled={actionsDisabled}>
                    导入配置
                  </Button>
                  <Button
                    size="md"
                    variant="plain"
                    onClick={() => {
                      setImportOpen(false);
                      setConfirm(null);
                    }}
                  >
                    取消
                  </Button>
                </div>
                {isLinux && (
                  <p className="text-caption text-secondary">
                    服务端仅允许 HTTPS 链接并执行三层 SSRF 防护，自动阻断内网/管理口重定向且不记录订阅凭据。
                  </p>
                )}
              </form>
            )}

            {deleteTarget !== null && deletableProfiles.includes(deleteTarget) && (
              <div className="flex flex-wrap items-center gap-2 rounded-lg border border-outline bg-surface-subtle p-2 text-xs">
                <span className="text-red-fg">删除配置文件</span>
                <Select
                  className="w-auto max-w-48"
                  aria-label="要删除的配置"
                  value={deleteTarget}
                  disabled={configBusy}
                  onChange={(e) => setDeleteTarget(e.target.value)}
                >
                  {deletableProfiles.map((name) => (
                    <option key={name}>{name}</option>
                  ))}
                </Select>
                <Button
                  size="md"
                  variant="destructive"
                  disabled={actionsDisabled}
                  onClick={() =>
                    void runConfigAction(async () => {
                      if (
                        await manageProfile(
                          () => surgeBridge.deleteProfile(deleteTarget, baseRevision),
                          "已删除配置",
                          `删除配置 ${deleteTarget} 时检测到版本冲突`
                        )
                      ) {
                        setDeleteTarget(null);
                      }
                    })
                  }
                >
                  确认删除
                </Button>
                <Button
                  size="md"
                  variant="plain"
                  onClick={() => {
                    setDeleteTarget(null);
                    setConfirm(null);
                  }}
                >
                  取消
                </Button>
              </div>
            )}

            {confirm && (
              <Banner tone="orange">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>当前配置有未保存的更改</span>
                  <div className="flex gap-2">
                    <Button variant="plain" onClick={() => setConfirm(null)}>
                      取消
                    </Button>
                    <Button variant="destructive" onClick={confirm.run} disabled={actionsDisabled}>
                      {confirm.label}
                    </Button>
                  </div>
                </div>
              </Banner>
            )}

            {remoteChangedNotice && conflictBannerRev === null && (
              <Banner tone="orange" icon={<AlertTriangle className="size-3.5" />}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    服务端配置已在其他端更新（活动配置 <strong className="font-mono">{remoteChangedNotice.name}</strong> · 版本{" "}
                    <strong>#{remoteChangedNotice.revision}</strong>），已为您保留本地草稿（基准 #{baseRevision}）。保存时将进入 409 冲突对比。
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button variant="secondary" onClick={() => void handleExportConf()}>
                      导出草稿副本
                    </Button>
                    <Button
                      variant="plain"
                      onClick={() => {
                        if (loadedName !== undefined && loadedContent !== undefined) {
                          setDraft({ name: loadedName, content: loadedContent });
                          setBaseRevision(loadedRevision);
                          setRemoteChangedNotice(null);
                        }
                      }}
                    >
                      放弃草稿并加载新版
                    </Button>
                  </div>
                </div>
              </Banner>
            )}

            {conflictBannerRev !== null && (
              <Banner tone="orange" icon={<AlertTriangle className="size-3.5" />}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    已保留您的本地草稿，并将提交基准同步至服务端版本 <strong>#{conflictBannerRev}</strong>。核对无误后点击「保存并热重载」即可覆盖提交。
                  </span>
                  <Button
                    variant="plain"
                    onClick={() => {
                      if (loadedName !== undefined && loadedContent !== undefined) {
                        setDraft({ name: loadedName, content: loadedContent });
                        setBaseRevision(loadedRevision);
                        setConflictBannerRev(null);
                        setRemoteChangedNotice(null);
                      }
                    }}
                  >
                    放弃草稿并加载新版
                  </Button>
                </div>
              </Banner>
            )}

            {/* Dry-run validation preview results */}
            {validationResult && (
              <Banner
                tone={!validationResult.valid ? "red" : validationResult.warnings.length || validationResult.compatibilityIssues.length ? "orange" : "green"}
                onDismiss={() => setValidationResult(null)}
                className="max-h-40 shrink-0 overflow-y-auto tabular-nums"
              >
                <div className="space-y-1.5">
                  <div className="font-semibold">
                    {!validationResult.valid
                      ? `阻断错误（${validationResult.errors.length} 项）：已阻断应用并保留上次可用配置，禁止无提示转直连`
                      : validationResult.warnings.length || validationResult.compatibilityIssues.length
                        ? `干跑校验通过，包含 ${validationResult.warnings.length + validationResult.compatibilityIssues.length} 项跳过/降级提示`
                        : "干跑校验通过，配置语法与出口依赖完整"}
                  </div>
                  {validationResult.errors.map((err, i) => (
                    <div key={`verr-${i}`} className="flex items-start gap-1.5 break-all">
                      <Tag tone="red" mono>ERROR</Tag>
                      <span>{sanitizeRemoteText(err)}</span>
                    </div>
                  ))}
                  {validationResult.compatibilityIssues.map((issue, i) => (
                    <button
                      key={`vissue-${i}`}
                      type="button"
                      disabled={issue.lineNumber <= 0}
                      onClick={() => locateLine(issue.lineNumber, true)}
                      className="flex w-full items-start gap-1.5 py-0.5 text-left enabled:hover:underline max-md:min-h-11 max-md:items-center"
                    >
                      <Tag tone={issue.severity === "error" ? "red" : "orange"} mono>
                        {issue.kind.toUpperCase()}
                      </Tag>
                      <span className="break-all">
                        [{issue.section} · L{issue.lineNumber} · {sanitizeRemoteText(issue.source)}]{" "}
                        {sanitizeRemoteText(issue.message)}
                      </span>
                    </button>
                  ))}
                  {validationResult.warnings.map((w, i) => (
                    <div key={`vwarn-${i}`} className="flex items-start gap-1.5 break-all">
                      <Tag tone="orange" mono>WARN</Tag>
                      <span>{sanitizeRemoteText(w)}</span>
                    </div>
                  ))}
                </div>
              </Banner>
            )}

            {/* Section quick-jump pills + wrap toggle */}
            <div className="flex items-center gap-1.5">
              {sections.size > 0 && (
                <nav className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto py-0.5 scrollbar-none" aria-label="配置段落">
                  {[...sections].map(([name, line]) => (
                    <Button key={name} pill className="shrink-0 font-mono max-md:min-h-11" onClick={() => locateLine(line)}>
                      {name}
                    </Button>
                  ))}
                </nav>
              )}
              <Button
                variant="plain"
                pill
                active={wordWrap}
                aria-pressed={wordWrap}
                title="切换自动换行"
                onClick={() => setWordWrap((v) => !v)}
                icon={<WrapText className="size-3.5" />}
                className="shrink-0 max-md:min-h-11"
              >
                <span className="hidden sm:inline">自动换行</span>
              </Button>
            </div>

            {/* Code editor */}
            <div className="flex min-h-24 flex-1 overflow-hidden rounded-md border border-outline bg-field focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/20 md:min-h-36">
              {!wordWrap && (
                <div
                  ref={gutter}
                  aria-hidden="true"
                  className="min-w-8 shrink-0 overflow-hidden border-r border-separator bg-surface-subtle px-1.5 py-3 text-right font-mono text-xs leading-[20px] text-tertiary select-none tabular-nums max-md:min-w-10 max-md:text-[16px] max-md:leading-[22px] md:w-auto md:px-2"
                >
                  {lines.map((_, index) => (
                    <div key={index}>{index + 1}</div>
                  ))}
                  <div className="h-5" />
                </div>
              )}
              <textarea
                ref={editor}
                aria-label="Surge 配置编辑器"
                className="min-w-0 flex-1 resize-none bg-transparent p-3 font-mono text-xs leading-[20px] outline-none max-md:text-[16px] max-md:leading-[22px] tabular-nums"
                value={draft.content}
                disabled={saving || configBusy}
                spellCheck={false}
                wrap={wordWrap ? "soft" : "off"}
                onFocus={() => setEditorFocused(true)}
                onBlur={() => setEditorFocused(false)}
                onScroll={(e) => {
                  if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
                }}
                onSelect={(e) => updateCursor(e.currentTarget)}
                onChange={(e) => {
                  setDraft({ ...draft, content: e.target.value });
                  updateCursor(e.currentTarget);
                }}
              />
            </div>

            {/* Desktop footer status line */}
            <div className="hidden flex-wrap justify-between gap-x-3 text-caption text-secondary tabular-nums md:flex">
              <span>{lines.length} 行 · {draft.content.length} 字符{isLinux ? ` · 基准版本 #${baseRevision}` : ""}</span>
              <span>行:列 {cursor.line}:{cursor.column} · Ctrl+S 保存</span>
            </div>
            </div>

            {/* Mobile pinned bottom save & validate bar (sibling of scroll area, always visible above soft keyboard) */}
            <div
              className="-mx-4 flex min-h-[52px] shrink-0 items-center justify-between gap-2 border-t border-separator bg-panel-solid/95 px-4 py-1.5 backdrop-blur-md md:hidden"
              onPointerDown={(e) => {
                // Prevent textarea blur from immediately re-expanding top chrome and shifting button positions before click fires
                if (editorFocused) e.preventDefault();
              }}
            >
              <div className="flex min-w-0 items-center gap-1.5 text-caption text-secondary tabular-nums">
                {dirty && <span className="size-2 shrink-0 rounded-full bg-orange" aria-label="有未保存修改" />}
                <span className="truncate font-mono">
                  L{cursor.line}:{cursor.column}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                {dirty && (
                  <Button
                    size="md"
                    variant="plain"
                    disabled={actionsDisabled}
                    onClick={() => {
                      setConfirm(null);
                      setDraft(lastLoaded.current);
                      setBaseRevision(loadedRevision);
                      setConflictBannerRev(null);
                      setRemoteChangedNotice(null);
                      setValidationResult(null);
                    }}
                  >
                    放弃
                  </Button>
                )}
                {isLinux && (
                  <Button
                    size="md"
                    variant="secondary"
                    disabled={validating || actionsDisabled}
                    onClick={() => void handleValidate()}
                  >
                    {validating ? "校验…" : "校验"}
                  </Button>
                )}
                <Button
                  data-save-profile-mobile
                  variant="primary"
                  size="md"
                  disabled={actionsDisabled || !draft.name.trim()}
                  onClick={() => void handleSave()}
                  icon={<Save className="size-3.5" />}
                >
                  {saving ? "保存中…" : "保存并重载"}
                </Button>
              </div>
            </div>
          </div>
        )}

        {/* .sgmodule composer */}
        {subTab === "sgmodule" && (
          <div className="grid min-h-0 flex-1 grid-cols-1 gap-5 overflow-y-auto lg:grid-cols-[minmax(0,2fr)_minmax(260px,1fr)] lg:overflow-hidden">
            <div className="flex min-h-64 min-w-0 flex-col gap-3 lg:min-h-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="min-w-0 text-xs text-secondary">
                  选择或粘贴 Surge <code className="font-mono text-primary">.sgmodule</code> 内容，将在 FINAL 前插入规则并执行 %APPEND%
                </p>
                <input
                  ref={moduleFile}
                  type="file"
                  accept=".sgmodule,.txt"
                  hidden
                  onChange={(e) => {
                    openModuleFile(e.target.files?.[0]);
                    e.target.value = "";
                  }}
                />
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="md" onClick={() => moduleFile.current?.click()} icon={<Upload className="size-3.5" />}>
                    选择 .sgmodule 文件
                  </Button>
                  <Button
                    variant="primary"
                    size="md"
                    icon={<Plus className="size-3.5" />}
                    onClick={applyModule}
                    disabled={applying || moduleBusy || writeDisabled || !moduleText.trim()}
                  >
                    挂载到当前配置
                  </Button>
                </div>
              </div>
              <TextArea
                aria-label="模块内容"
                onDragOver={(e) => {
                  if (e.dataTransfer.types.includes("Files")) e.preventDefault();
                }}
                onDrop={(e) => {
                  if (e.dataTransfer.files.length) {
                    e.preventDefault();
                    openModuleFile(e.dataTransfer.files[0]);
                  }
                }}
                className="min-h-48 flex-1 lg:min-h-0"
                value={moduleText}
                onChange={(e) => setModuleText(e.target.value)}
              />
            </div>

            <div className="min-h-0 space-y-5 lg:overflow-y-auto">
              <ModuleArguments metadata={moduleArguments} overrides={moduleOverrides} onChange={setModuleOverrides} />

              <Section title="已挂载模块">
                <GroupedList>
                  {moduleRecords.length ? (
                    moduleRecords.map((module) => (
                      <div key={module.id} className="space-y-1.5 px-3.5 py-2">
                        <div className="flex items-center gap-2">
                          <span className="min-w-0 flex-1 break-words font-medium">{sanitizeInspectionText(module.name)}</span>
                          <Switch
                            label={`启用 ${sanitizeInspectionText(module.name)}`}
                            checked={module.enabled}
                            disabled={applying || moduleBusy || writeDisabled}
                            onChange={() =>
                              void updateModule(
                                () =>
                                  surgeBridge.toggleAppliedModule(
                                    module.id,
                                    !module.enabled,
                                    modules?.revision ?? profile?.profileRevision ?? baseRevision
                                  ),
                                module.enabled ? "已停用模块" : "已启用模块",
                                `切换模块 ${module.name} 状态时检测到版本冲突`
                              )
                            }
                          />
                          <Button
                            variant="plain"
                            disabled={applying || moduleBusy || writeDisabled}
                            onClick={() =>
                              void updateModule(
                                () =>
                                  surgeBridge.removeAppliedModule(
                                    module.id,
                                    modules?.revision ?? profile?.profileRevision ?? baseRevision
                                  ),
                                "已移除模块",
                                `移除模块 ${module.name} 时检测到版本冲突`
                              )
                            }
                          >
                            移除
                          </Button>
                        </div>
                        {module.desc && <p className="text-xs break-words text-secondary">{sanitizeInspectionText(module.desc)}</p>}
                        {Object.keys(module.args).length > 0 && (
                          <details className="text-caption text-secondary">
                            <summary className="flex cursor-pointer items-center max-md:min-h-11">查看覆写参数</summary>
                            <dl className="mt-1 space-y-1 font-mono">
                              {Object.entries(module.args).map(([key, value]) => (
                                <div key={key} className="flex flex-wrap gap-x-2 break-all">
                                  <dt>{sanitizeInspectionText(key)}</dt>
                                  <dd>{sanitizeInspectionText(value)}</dd>
                                </div>
                              ))}
                            </dl>
                          </details>
                        )}
                      </div>
                    ))
                  ) : profile?.parsed.appliedModules.length ? (
                    profile.parsed.appliedModules.map((m, i) => (
                      <div key={`${m.name}-${i}`} className="px-3.5 py-2">
                        <div className="text-body font-medium break-words text-label">{sanitizeInspectionText(m.name)}</div>
                        <div className="text-xs break-words text-secondary">{sanitizeInspectionText(m.desc)}</div>
                      </div>
                    ))
                  ) : (
                    <div className="px-3.5 py-3 text-xs text-secondary">当前配置尚未挂载外部 .sgmodule</div>
                  )}
                </GroupedList>
              </Section>

              <Section
                title={<span className="tabular-nums">MITM 主机名 · {profile?.parsed.mitm.hostnames.length ?? 0}</span>}
                action={<Button variant="plain" onClick={onOpenMitm}>管理 MITM</Button>}
              >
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
            writeDisabled={writeDisabled}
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
      downloadText("sing-box.json", json, "application/json");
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
        <Button onClick={handleCopyJson} disabled={!json} icon={<Copy className="size-3.5" />}>
          复制 JSON
        </Button>
        <Button onClick={download} disabled={!json} icon={<Download className="size-3.5" />}>
          导出 .json
        </Button>
      </div>
      <pre className="min-h-0 flex-1 overflow-auto rounded-md border border-outline bg-field p-3 font-mono text-xs leading-relaxed text-label">
        {pieces.map((piece, index) =>
          index % 2 === 0 ? piece : <mark key={index} className="rounded-sm bg-orange/25 text-label">{piece}</mark>
        )}
      </pre>
    </div>
  );
}

function ExternalResourcesPanel({
  snapshot,
  actions,
  manualFeedback,
  writeDisabled = false,
  onDismissFeedback,
}: {
  snapshot: ExternalResourcesSnapshot;
  actions: ExternalResourceActions;
  manualFeedback: RefreshFeedback | null;
  writeDisabled?: boolean;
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
        <SegmentedControl scrollable aria-label="外部资源分类" options={RESOURCE_FILTERS} value={filter} onChange={setFilter} />
        <div className="flex items-center gap-3">
          <span className="text-xs text-secondary tabular-nums" title={lastSyncAt ? formatExactTime(lastSyncAt) : undefined}>
            {lastSyncAt ? `最近同步 ${formatRelativeTime(lastSyncAt, actions.nowMs)}` : "尚未同步"}
          </span>
          <ResourceRefreshButton
            variant="primary"
            size="sm"
            disabled={total === 0 || writeDisabled}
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

function ModuleArguments({
  metadata,
  overrides,
  onChange,
}: {
  metadata: ReturnType<typeof parseModuleArguments>;
  overrides: Map<string, string>;
  onChange: (values: Map<string, string>) => void;
}) {
  const [newKey, setNewKey] = useState("");
  const key = newKey.trim();
  const keys = new Set([...metadata.defaults.keys(), ...overrides.keys()]);
  const generalDescription =
    metadata.argumentsDesc && !Array.from(metadata.descriptions.keys()).some((name) => metadata.defaults.has(name));
  const addArgument = (event: React.FormEvent) => {
    event.preventDefault();
    if (!key || keys.has(key)) return;
    const next = new Map(overrides);
    next.set(key, "");
    onChange(next);
    setNewKey("");
  };

  return (
    <Section
      title="参数覆写 (#!arguments)"
      action={
        <Button variant="plain" disabled={overrides.size === 0} onClick={() => onChange(new Map())}>
          恢复默认
        </Button>
      }
    >
      {generalDescription && (
        <p className="mb-2 px-1 text-xs break-words text-secondary">{sanitizeInspectionText(metadata.argumentsDesc!)}</p>
      )}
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
                <label htmlFor={inputId} className="min-w-0 truncate font-mono text-xs tabular-nums" title={label}>
                  {label}
                </label>
                <Tag tone={overridden ? "accent" : "gray"}>{overridden ? "已覆写" : "默认"}</Tag>
              </div>
              {description && <p className="text-caption break-words text-secondary">{sanitizeInspectionText(description)}</p>}
              <div className="flex items-center gap-1.5">
                <TextField
                  id={inputId}
                  className="min-w-0 flex-1 tabular-nums"
                  mono
                  value={overrides.get(name) ?? metadata.defaults.get(name) ?? ""}
                  onChange={(event) => {
                    const next = new Map(overrides);
                    if (event.target.value === metadata.defaults.get(name)) next.delete(name);
                    else next.set(name, event.target.value);
                    onChange(next);
                  }}
                />
                <Button
                  variant="plain"
                  disabled={!overridden}
                  onClick={() => {
                    const next = new Map(overrides);
                    next.delete(name);
                    onChange(next);
                  }}
                >
                  {declared ? "重置" : "移除"}
                </Button>
              </div>
            </div>
          );
        })}
        <form className="flex items-center gap-1.5 px-3.5 py-2" onSubmit={addArgument}>
          <TextField
            mono
            className="min-w-0 flex-1"
            aria-label="自定义参数键名"
            placeholder="自定义参数键名"
            value={newKey}
            onChange={(event) => setNewKey(event.target.value)}
          />
          <Button type="submit" disabled={!key || keys.has(key)} icon={<Plus className="size-3" />}>
            添加
          </Button>
        </form>
      </GroupedList>
    </Section>
  );
}
