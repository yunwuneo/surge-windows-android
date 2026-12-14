import { useEffect, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Download,
  Loader2,
  RefreshCw,
  RotateCcw,
  Shield,
  WifiOff,
} from "lucide-react";
import { downloadText } from "../lib/download";
import { useDrafts } from "../lib/draftStore";
import { sanitizeRemoteText } from "../lib/format";
import { useTrialRemainingSecs } from "../lib/trialCountdown";
import type { SseConnectionState } from "../lib/webBridge";
import type { GatewayStatus, PendingTrialState } from "../types/server";
import type { NavTab, RuntimeStatus } from "../types/surge";
import { Banner, Button, cn, useToast } from "./ui";

interface GlobalStatusStackProps {
  pendingTrial: PendingTrialState | null;
  sseState: SseConnectionState | null;
  gatewayStatus: GatewayStatus | null;
  runtimeStatus: RuntimeStatus;
  activeTab: NavTab;
  viewingGatewaySettings?: boolean;
  activeError: string | null;
  needsCaTrust: boolean;
  viewingCa: boolean;
  caBannerDismissed: boolean;
  isLinuxServer: boolean;
  trialBusy: boolean;
  onConfirmTrial: (trialId: string) => void;
  onRollbackTrial: (trialId?: string) => void;
  onReconnectSse: () => void;
  onDismissError: () => void;
  onDismissCaBanner: () => void;
  onOpenMitmCa: () => void;
  onOpenGatewaySettings: () => void;
}

function formatClockMs(ts: number | null): string {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleTimeString("zh-CN", { hour12: false });
  } catch {
    return "—";
  }
}

export function GlobalStatusStack({
  pendingTrial,
  sseState,
  gatewayStatus,
  runtimeStatus,
  activeTab,
  viewingGatewaySettings = false,
  activeError,
  needsCaTrust,
  viewingCa,
  caBannerDismissed,
  isLinuxServer,
  trialBusy,
  onConfirmTrial,
  onRollbackTrial,
  onReconnectSse,
  onDismissError,
  onDismissCaBanner,
  onOpenMitmCa,
  onOpenGatewaySettings,
}: GlobalStatusStackProps) {
  const showToast = useToast();
  const drafts = useDrafts();
  const [expandedAllMobile, setExpandedAllMobile] = useState(false);
  const [trialDetailExpanded, setTrialDetailExpanded] = useState(false);

  const liveTrialSecs = useTrialRemainingSecs(pendingTrial);
  const [nowMs, setNowMs] = useState(Date.now);

  const needsRetryTicker = Boolean(sseState?.stale && sseState.nextRetryAt);
  useEffect(() => {
    if (!needsRetryTicker) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [needsRetryTicker]);

  const trialRemainingSecs = liveTrialSecs ?? (pendingTrial ? Math.max(0, Math.ceil(pendingTrial.remainingSecs)) : 0);
  const trialTotalSecs = Math.max(1, pendingTrial?.totalSecs || 60);
  const trialPct = Math.max(0, Math.min(100, (trialRemainingSecs / trialTotalSecs) * 100));
  const trialUrgent = trialRemainingSecs <= 15;

  const isStale = Boolean(sseState?.stale);
  const retryInSecs = sseState?.nextRetryAt ? Math.max(0, Math.ceil((sseState.nextRetryAt - nowMs) / 1000)) : 0;

  const ipv4State = gatewayStatus?.ipv4GatewayState ?? runtimeStatus.ipv4GatewayState ?? "disabled";
  const phase = gatewayStatus?.phase;
  const showGatewayFault =
    isLinuxServer &&
    activeTab !== "overview" &&
    !viewingGatewaySettings &&
    (ipv4State === "direct_fallback" ||
      phase === "degraded_fail_closed" ||
      phase === "stopped_fail_closed" ||
      (ipv4State === "fail_closed" && !runtimeStatus.engineRunning));

  const profileDraft = drafts.find((d) => d.key === "profile" && typeof d.content === "string");

  const exportProfileDraft = () => {
    if (!profileDraft?.content) return;
    try {
      const name = (profileDraft.filename || "draft.conf").replace(/\.conf$/i, "") + ".draft.conf";
      downloadText(name, profileDraft.content, "text/plain;charset=utf-8");
      showToast({ tone: "success", message: `已导出草稿副本 ${name}` });
    } catch {
      showToast({ tone: "error", message: "无法导出草稿副本" });
    }
  };

  // Build prioritized banner entries
  const items: Array<{ id: string; node: React.ReactNode }> = [];

  // P0: Pending Network Trial Confirmation
  if (pendingTrial) {
    items.push({
      id: "p0-trial",
      node: (
        <div
          data-status-banner
          role={trialUrgent ? "alert" : "status"}
          aria-live={trialUrgent ? "assertive" : "polite"}
          className={cn(
            "relative overflow-hidden border-b border-l-[3px] px-4 py-2.5 text-xs md:px-6",
            trialUrgent
              ? "border-b-red/35 border-l-red bg-red/12 text-red-fg"
              : "border-b-orange/35 border-l-orange bg-orange/12 text-orange-fg"
          )}
        >
          <div className="flex flex-col gap-2 md:flex-row md:items-center md:justify-between">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2 font-semibold tabular-nums">
                <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
                <span>
                  待确认网络变更 · 剩余 <strong>{trialRemainingSecs}</strong> 秒后自动回滚
                </span>
              </div>
              {isStale ? (
                <p className="text-caption leading-relaxed text-primary tabular-nums">
                  管理连接暂时中断（数据停留在 <strong>{formatClockMs(sseState?.lastSyncAt ?? null)}</strong>
                  {retryInSecs > 0 ? ` · ${retryInSecs}s 后重试` : ""}）；若新配置导致管理通道不可达，服务端将在约 {trialRemainingSecs} 秒后自动恢复上一配置。
                </p>
              ) : (
                <button
                  type="button"
                  onClick={() => setTrialDetailExpanded((v) => !v)}
                  className="flex min-h-11 max-w-full items-center py-1 text-left text-caption text-primary/90 hover:underline md:min-h-0 md:py-0"
                >
                  <span className={cn(!trialDetailExpanded && "line-clamp-1")}>
                    {pendingTrial.summary || "高风险网关 / 网络入口变更试运行中"}
                  </span>
                </button>
              )}
            </div>
            <div className="grid shrink-0 grid-cols-2 gap-2 md:flex md:items-center">
              {isStale ? (
                <>
                  {profileDraft && (
                    <Button
                      size="md"
                      variant="secondary"
                      onClick={exportProfileDraft}
                      className="min-h-11 md:min-h-7"
                      icon={<Download className="size-3.5" />}
                    >
                      导出草稿副本
                    </Button>
                  )}
                  <Button
                    size="md"
                    variant="primary"
                    onClick={onReconnectSse}
                    className={cn("min-h-11 md:min-h-7", !profileDraft && "col-span-2")}
                    icon={<RefreshCw className="size-3.5" />}
                  >
                    立即重连
                  </Button>
                </>
              ) : (
                <>
                  <Button
                    size="md"
                    variant="destructive"
                    disabled={trialBusy}
                    onClick={() => onRollbackTrial(pendingTrial.trialId)}
                    className="min-h-11 md:min-h-7"
                    icon={<RotateCcw className="size-3.5" />}
                  >
                    立即回滚
                  </Button>
                  <Button
                    size="md"
                    variant="primary"
                    disabled={trialBusy}
                    onClick={() => onConfirmTrial(pendingTrial.trialId)}
                    className="min-h-11 md:min-h-7"
                    icon={trialBusy ? <Loader2 className="size-3.5 animate-spin motion-reduce:animate-none" /> : <CheckCircle2 className="size-3.5" />}
                  >
                    确认生效
                  </Button>
                </>
              )}
            </div>
          </div>
          <div className="absolute inset-x-0 bottom-0 h-0.5 bg-current/15" aria-hidden="true">
            <div
              className={cn("h-full transition-[width] duration-500 ease-linear motion-reduce:transition-none", trialUrgent ? "bg-red" : "bg-orange")}
              style={{ width: `${trialPct}%` }}
            />
          </div>
        </div>
      ),
    });
  }

  // P1: SSE Disconnected / Stale Data Banner (shown separately when no active trial merged it)
  if (isStale && !pendingTrial && sseState) {
    const unreachable = sseState.phase === "disconnected";
    items.push({
      id: "p1-stale",
      node: (
        <div
          data-status-banner
          role="alert"
          className={cn(
            "flex flex-col gap-2 border-b border-l-[3px] px-4 py-2.5 text-xs md:flex-row md:items-center md:justify-between md:px-6",
            unreachable
              ? "border-b-red/35 border-l-red bg-red/10 text-red-fg"
              : "border-b-orange/35 border-l-orange bg-orange/10 text-orange-fg"
          )}
        >
          <div className="flex min-w-0 flex-1 items-start gap-2">
            {unreachable ? (
              <WifiOff className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            ) : (
              <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin motion-reduce:animate-none" aria-hidden="true" />
            )}
            <div className="min-w-0 space-y-0.5">
              <div className="font-medium tabular-nums">
                {unreachable
                  ? "连接已断开 · 数据可能已过期"
                  : `与服务器断开连接，正在重连${retryInSecs > 0 ? `（${retryInSecs}s 后重试）` : "…"}`}
              </div>
              <p className="text-caption text-primary/85 tabular-nums">
                页面数据停留在 <strong>{formatClockMs(sseState.lastSyncAt)}</strong>（已过期）；已暂停写操作以防覆盖，未保存草稿已保留在内存中。
              </p>
            </div>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {profileDraft && (
              <Button
                size="md"
                variant="secondary"
                onClick={exportProfileDraft}
                icon={<Download className="size-3.5" />}
                className="max-md:min-h-11"
              >
                导出草稿副本
              </Button>
            )}
            <Button
              size="md"
              variant="primary"
              onClick={onReconnectSse}
              icon={<RefreshCw className="size-3.5" />}
              className="max-md:min-h-11"
            >
              立即重连
            </Button>
          </div>
        </div>
      ),
    });
  }

  // P2: Bypass Gateway Fault Alert
  if (showGatewayFault) {
    const isDirectFallback = ipv4State === "direct_fallback";
    items.push({
      id: "p2-gateway",
      node: (
        <div
          data-status-banner
          role="alert"
          className={cn(
            "flex flex-wrap items-center justify-between gap-2 border-b border-l-[3px] px-4 py-2 text-xs md:px-6",
            isDirectFallback
              ? "border-b-orange/35 border-l-orange bg-orange/12 text-orange-fg"
              : "border-b-red/35 border-l-red bg-red/10 text-red-fg"
          )}
        >
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <span className="leading-snug font-medium break-words">
              {isDirectFallback
                ? "旁路网关处于故障直连告警中：受管设备正经原路由直连，分流/解密已失效"
                : "旁路网关处于故障阻断中（fail_closed）：受管设备外网已阻断，管理通道正常"}
            </span>
          </div>
          <Button variant="plain" onClick={onOpenGatewaySettings}>
            查看网关状态
          </Button>
        </div>
      ),
    });
  }

  // P3: Runtime Error
  if (activeError) {
    items.push({
      id: "p3-error",
      node: (
        <div className="px-4 pt-2.5 pb-1.5 md:px-6 md:pt-3.5">
          <Banner icon={<AlertCircle className="size-3.5" />} onDismiss={onDismissError}>
            {sanitizeRemoteText(activeError)}
          </Banner>
        </div>
      ),
    });
  }

  // P3: MITM CA Trust / Expiry Banner
  if (needsCaTrust && !viewingCa && !caBannerDismissed) {
    const expired = runtimeStatus.mitm.ca.trustStatus === "expired";
    items.push({
      id: "p3-ca",
      node: (
        <div className="px-4 pt-2.5 pb-1.5 md:px-6 md:pt-3.5">
          <Banner
            tone={expired ? "red" : "orange"}
            icon={<Shield className="size-3.5" />}
            onDismiss={onDismissCaBanner}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                {expired
                  ? "HTTPS 解密的根证书已过期。"
                  : isLinuxServer
                    ? "HTTPS 解密已启用，请各终端下载并手动信任 CA 公钥证书。"
                    : "HTTPS 解密需要受系统信任的根证书。"}
              </span>
              <Button variant="plain" onClick={onOpenMitmCa}>
                前往 CA 管理
              </Button>
            </div>
          </Banner>
        </div>
      ),
    });
  }

  if (items.length === 0) return null;

  const extraMobileCount = Math.max(0, items.length - 2);

  return (
    <div className="shrink-0">
      {items.map((item, idx) => (
        <div
          key={item.id}
          className={cn(idx >= 2 && !expandedAllMobile && "hidden md:block")}
        >
          {item.node}
        </div>
      ))}
      {extraMobileCount > 0 && (
        <div className="border-b border-separator bg-surface-subtle px-4 md:hidden">
          <button
            type="button"
            onClick={() => setExpandedAllMobile((v) => !v)}
            className="flex min-h-11 w-full items-center justify-between text-caption font-medium text-secondary hover:text-primary"
          >
            <span>
              {expandedAllMobile
                ? "收起额外系统提示"
                : `另有 ${extraMobileCount} 项系统提示（展开）`}
            </span>
            <ChevronDown className={cn("size-3.5 transition-transform", expandedAllMobile && "rotate-180")} />
          </button>
        </div>
      )}
    </div>
  );
}
