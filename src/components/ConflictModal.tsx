import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Download, RefreshCw, ShieldAlert, X } from "lucide-react";
import { downloadText } from "../lib/download";
import { formatRelativeTime } from "../lib/format";
import type { ConflictResourceKind } from "../lib/webBridge";
import { Button, cn, SegmentedControl, Tag, useToast } from "./ui";

export interface ConflictFieldDiff {
  field: string;
  localValue: string;
  serverValue: string;
}

export interface ConflictModalData {
  resource: ConflictResourceKind;
  title: string;
  expectedRevision: number;
  currentRevision: number;
  updatedAt?: string | null;
  filename?: string;
  localText?: string;
  serverText?: string;
  fieldDiffs?: ConflictFieldDiff[];
  onKeepLocalDraft: (nextRevision: number) => void;
  onLoadServerLatest: () => void;
  /** Called if user dismisses with Esc/Close without deciding — never advances baseRevision. */
  onDismiss?: () => void;
}

interface ConflictModalProps {
  conflict: ConflictModalData | null;
  onClose: () => void;
}

function computeLineSummary(localText: string, serverText: string) {
  const localLines = localText.split(/\r?\n/);
  const serverLines = serverText.split(/\r?\n/);
  const serverSet = new Set(serverLines);
  const localSet = new Set(localLines);
  const added = localLines.filter((l) => !serverSet.has(l)).length;
  const removed = serverLines.filter((l) => !localSet.has(l)).length;
  return { localCount: localLines.length, serverCount: serverLines.length, added, removed };
}

export function ConflictModal({ conflict, onClose }: ConflictModalProps) {
  const showToast = useToast();
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [viewMode, setViewMode] = useState<"summary" | "local" | "server">("summary");

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (conflict) {
      setViewMode("summary");
      if (!modal.open) modal.showModal();
    } else if (modal.open) {
      modal.close();
    }
    return () => {
      if (modal.open) modal.close();
    };
  }, [conflict]);

  const textSummary = useMemo(() => {
    if (!conflict?.localText || conflict.serverText === undefined) return null;
    return computeLineSummary(conflict.localText, conflict.serverText);
  }, [conflict?.localText, conflict?.serverText]);

  if (!conflict) return null;

  const exportBackup = () => {
    if (!conflict.localText) return;
    try {
      const base = (conflict.filename || "surge.conf").replace(/\.conf$/i, "");
      const filename = `${base}.conflict-v${conflict.expectedRevision}.conf`;
      downloadText(filename, conflict.localText, "text/plain;charset=utf-8");
      showToast({ tone: "success", message: `已导出本地草稿备份 ${filename}` });
    } catch {
      showToast({ tone: "error", message: "无法导出草稿备份" });
    }
  };

  return (
    <dialog
      ref={dialogRef}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="conflict-title"
      className={cn(
        "bottom-sheet-dialog sheet-enter fixed inset-x-0 bottom-0 top-auto m-0 max-h-[90dvh] w-full max-w-none overflow-hidden rounded-t-2xl border-t border-outline-strong bg-panel-solid text-primary shadow-overlay open:flex open:flex-col",
        "md:inset-0 md:m-auto md:max-h-[85dvh] md:w-[min(34rem,calc(100%-2rem))] md:rounded-panel md:border"
      )}
      onCancel={(event) => {
        event.preventDefault();
        conflict.onDismiss?.();
        onClose();
      }}
    >
      <div className="flex shrink-0 justify-center pt-2 pb-1 md:hidden" aria-hidden="true">
        <span className="h-1 w-9 rounded-full bg-outline-strong" />
      </div>

      <header className="flex shrink-0 items-start gap-3 border-b border-separator px-4 py-3.5 sm:px-5">
        <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-orange/15 text-orange-fg">
          <AlertTriangle className="size-5" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <h2 id="conflict-title" className="text-body font-semibold text-primary">
            检测到配置版本冲突（409 Conflict）
          </h2>
          <p className="mt-0.5 break-words text-xs text-secondary">{conflict.title}</p>
        </div>
        <Button
          variant="plain"
          square
          aria-label="暂不处理并关闭"
          onClick={() => {
            conflict.onDismiss?.();
            onClose();
          }}
          icon={<X className="size-4" />}
        />
      </header>

      <div className="min-h-0 flex-1 space-y-3.5 overflow-y-auto px-5 py-4 text-xs">
        <div className="grid grid-cols-2 gap-2 rounded-lg border border-outline bg-surface-subtle p-3 tabular-nums">
          <div>
            <div className="text-caption text-secondary">本地草稿基准版本</div>
            <div className="mt-0.5 font-mono text-body font-semibold">#{conflict.expectedRevision}</div>
          </div>
          <div>
            <div className="text-caption text-secondary">服务器当前版本</div>
            <div className="mt-0.5 flex items-center gap-1.5 font-mono text-body font-semibold text-orange-fg">
              <span>#{conflict.currentRevision}</span>
              {conflict.updatedAt && (
                <span className="font-sans text-caption font-normal text-secondary">
                  （{formatRelativeTime(conflict.updatedAt)}）
                </span>
              )}
            </div>
          </div>
        </div>

        <p className="leading-relaxed text-secondary">
          另一会话或设备在您编辑期间已提交新版本。为避免静默覆盖他人修改，请选择以下处理方式：
        </p>

        {/* Text diff preview (.conf) */}
        {conflict.localText !== undefined && conflict.serverText !== undefined && (
          <div className="space-y-2 rounded-lg border border-outline bg-surface p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-label">文本差异对照</span>
              <SegmentedControl
                size="sm"
                aria-label="冲突对照视图"
                value={viewMode}
                onChange={setViewMode}
                options={[
                  { value: "summary", label: "变更摘要" },
                  { value: "local", label: "本地草稿" },
                  { value: "server", label: "服务器新版" },
                ]}
              />
            </div>
            {viewMode === "summary" && textSummary && (
              <div className="flex flex-wrap items-center gap-2 pt-1 tabular-nums">
                <Tag>本地 {textSummary.localCount} 行</Tag>
                <Tag tone="accent">服务端 {textSummary.serverCount} 行</Tag>
                <Tag tone="green">本地新增/修改约 {textSummary.added} 行</Tag>
                <Tag tone="orange">服务端独有约 {textSummary.removed} 行</Tag>
              </div>
            )}
            {viewMode === "local" && (
              <pre className="max-h-52 overflow-auto rounded-md border border-outline bg-field p-2.5 font-mono text-caption leading-relaxed select-text">
                {conflict.localText}
              </pre>
            )}
            {viewMode === "server" && (
              <pre className="max-h-52 overflow-auto rounded-md border border-outline bg-field p-2.5 font-mono text-caption leading-relaxed select-text">
                {conflict.serverText}
              </pre>
            )}
          </div>
        )}

        {/* Structured field diffs (Gateway / Settings) */}
        {conflict.fieldDiffs && conflict.fieldDiffs.length > 0 && (
          <div className="overflow-hidden rounded-lg border border-outline bg-surface">
            <div className="thead hidden grid-cols-3 gap-2 border-b border-separator px-3 py-1.5 text-caption font-medium text-secondary sm:grid">
              <span>冲突字段</span>
              <span>本地修改</span>
              <span>服务器当前值</span>
            </div>
            <div className="divide-y divide-separator">
              {conflict.fieldDiffs.map((row) => (
                <div key={row.field} className="grid grid-cols-1 gap-1.5 px-3 py-2 font-mono text-caption sm:grid-cols-3 sm:gap-2">
                  <span className="font-sans font-medium text-label">{row.field}</span>
                  <div className="min-w-0 break-all text-accent-fg">
                    <span className="mr-1 font-sans text-secondary sm:hidden">本地:</span>
                    {row.localValue}
                  </div>
                  <div className="min-w-0 break-all text-orange-fg">
                    <span className="mr-1 font-sans text-secondary sm:hidden">服务端:</span>
                    {row.serverValue}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      <footer className="flex shrink-0 flex-col gap-2 border-t border-separator bg-surface-subtle px-4 pt-3 pb-[max(0.75rem,var(--safe-bottom))] sm:px-5">
        <Button
          variant="primary"
          size="lg"
          block
          className="max-md:h-auto max-md:py-2.5 max-md:whitespace-normal text-center"
          icon={<ShieldAlert className="size-4 shrink-0" />}
          onClick={() => {
            conflict.onKeepLocalDraft(conflict.currentRevision);
            onClose();
          }}
        >
          {conflict.localText !== undefined || (conflict.fieldDiffs && conflict.fieldDiffs.length > 0) || conflict.resource !== "profile"
            ? `保留本地草稿并核对（同步 #${conflict.currentRevision}）`
            : `同步版本号 #${conflict.currentRevision} 后重试`}
        </Button>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <Button
            variant="destructive"
            size="md"
            block
            className="min-h-11 sm:min-h-9 max-md:h-auto max-md:py-2.5 max-md:whitespace-normal text-center"
            icon={<RefreshCw className="size-3.5 shrink-0" />}
            onClick={() => {
              conflict.onLoadServerLatest();
              onClose();
            }}
          >
            加载服务器最新版
          </Button>
          {conflict.localText !== undefined && (
            <Button
              variant="secondary"
              size="md"
              block
              className="min-h-11 sm:min-h-9 max-md:h-auto max-md:py-2.5 max-md:whitespace-normal text-center"
              icon={<Download className="size-3.5 shrink-0" />}
              onClick={exportBackup}
            >
              导出本地草稿备份 (.conf)
            </Button>
          )}
        </div>
      </footer>
    </dialog>
  );
}
