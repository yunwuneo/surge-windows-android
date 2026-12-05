import { useEffect, useState } from "react";
import { AlertTriangle, Check, Copy, Plus, Save } from "lucide-react";
import type { ProfileSummary } from "../types/surge";
import {
  Banner,
  Button,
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
  onSwitchProfile: (name: string) => Promise<void>;
  onSaveProfile: (name: string, content: string) => Promise<void>;
  onApplyModule: (moduleText: string, args: Record<string, string>) => Promise<void>;
}

type SubTab = "conf" | "sgmodule" | "singbox";

const SAMPLE_SGMODULE = `#!name=Bilibili & AI 增强分流模块
#!desc=演示 Surge .sgmodule 参数替换 ({{{arg}}}) 与 %APPEND% 无损合并能力
#!arguments=ai_policy:AI-Suite,extra_mitm:*.biliapi.net

[Rule]
DOMAIN-SUFFIX,perplexity.ai,{{{ai_policy}}}
DOMAIN-SUFFIX,cursor.sh,{{{ai_policy}}}

[MITM]
hostname = %APPEND% {{{extra_mitm}}}
`;

export function ProfilesView({
  profile,
  profileList,
  onSwitchProfile,
  onSaveProfile,
  onApplyModule,
}: ProfilesViewProps) {
  const [subTab, setSubTab] = useState<SubTab>("conf");
  const [draftName, setDraftName] = useState(profile?.name ?? "default.conf");
  const [draftContent, setDraftContent] = useState(profile?.rawContent ?? "");
  const [moduleText, setModuleText] = useState(SAMPLE_SGMODULE);
  const [moduleArgKey, setModuleArgKey] = useState("ai_policy");
  const [moduleArgVal, setModuleArgVal] = useState("AI-Suite");
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (profile) {
      setDraftName(profile.name);
      setDraftContent(profile.rawContent);
    }
  }, [profile]);

  const handleSave = async () => {
    setSaving(true);
    try {
      await onSaveProfile(draftName, draftContent);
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

  const tabs: Array<{ value: SubTab; label: string }> = [
    { value: "conf", label: "配置编辑" },
    { value: "sgmodule", label: `模块 (${profile?.parsed.appliedModules.length ?? 0})` },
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
            <SegmentedControl options={tabs} value={subTab} onChange={setSubTab} />
            <Select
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
        {hasDiagnostics && (
          <Banner tone="orange" className="shrink-0">
            <div className="space-y-1">
              {profile.parsed.diagnostics.map((d, i) => (
                <div key={`diag-${i}`} className="flex items-center gap-2">
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span>
                    [{d.section} · L{d.lineNumber}] {d.message}
                  </span>
                </div>
              ))}
              {profile.compilerWarnings.map((w, i) => (
                <div key={`warn-${i}`} className="flex items-center gap-2">
                  <AlertTriangle className="size-3.5 shrink-0" />
                  <span>{w}</span>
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
                  value={draftName}
                  onChange={(e) => setDraftName(e.target.value)}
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
              value={draftContent}
              onChange={(e) => setDraftContent(e.target.value)}
            />
          </div>
        )}

        {/* .sgmodule composer */}
        {subTab === "sgmodule" && (
          <div className="grid min-h-0 flex-1 grid-cols-[minmax(0,2fr)_minmax(260px,1fr)] gap-5">
            <div className="flex min-h-0 flex-col gap-3">
              <div className="flex items-center justify-between gap-3">
                <p className="text-xs text-secondary">
                  粘贴 Surge <code className="font-mono text-primary">.sgmodule</code>{" "}
                  内容，将在 FINAL 前插入规则并执行 %APPEND%
                </p>
                <Button
                  variant="primary"
                  size="md"
                  icon={<Plus className="size-3.5" />}
                  onClick={() =>
                    onApplyModule(
                      moduleText,
                      moduleArgKey.trim() ? { [moduleArgKey.trim()]: moduleArgVal } : {}
                    )
                  }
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
              <Section title="参数覆写 (#!arguments)">
                <GroupedList>
                  <FormRow label="键名">
                    <TextField
                      mono
                      value={moduleArgKey}
                      onChange={(e) => setModuleArgKey(e.target.value)}
                    />
                  </FormRow>
                  <FormRow label="值">
                    <TextField
                      mono
                      value={moduleArgVal}
                      onChange={(e) => setModuleArgVal(e.target.value)}
                    />
                  </FormRow>
                </GroupedList>
              </Section>

              <Section title="已挂载模块">
                <GroupedList>
                  {profile?.parsed.appliedModules.length ? (
                    profile.parsed.appliedModules.map((m, i) => (
                      <div key={`${m.name}-${i}`} className="px-3.5 py-2">
                        <div className="text-body font-medium text-label">{m.name}</div>
                        <div className="text-xs text-secondary">{m.desc}</div>
                      </div>
                    ))
                  ) : (
                    <div className="px-3.5 py-3 text-xs text-secondary">
                      当前会话尚未挂载外部 .sgmodule
                    </div>
                  )}
                </GroupedList>
              </Section>

              <Section title={`MITM 主机名 · ${profile?.parsed.mitm.hostnames.length ?? 0}`}>
                <div className="flex flex-wrap gap-1.5">
                  {profile?.parsed.mitm.hostnames.map((h) => (
                    <Tag key={h} mono>
                      {h}
                    </Tag>
                  ))}
                </div>
              </Section>
            </div>
          </div>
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

function FormRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center gap-3 px-3.5 py-2">
      <span className="w-10 shrink-0 text-xs text-secondary">{label}</span>
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}
