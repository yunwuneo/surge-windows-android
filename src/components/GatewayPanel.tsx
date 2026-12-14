import { useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  Cpu,
  Globe,
  Loader2,
  Network,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { formatExactTime } from "../lib/format";
import { useTrialRemainingSecs } from "../lib/trialCountdown";
import type {
  DataPlaneState,
  FailurePolicy,
  GatewayStatus,
  Ipv4GatewayState,
  Ipv6CoverageState,
} from "../types/server";
import type { RuntimeStatus } from "../types/surge";
import { Button, Card, cn, StatusDot, Tag } from "./ui";
import type { Tone } from "./ui/Tag";

export function formatFailurePolicyLabel(policy?: FailurePolicy | null): string {
  return policy === "fail_open_direct" ? "故障直连" : "故障阻断";
}

export function formatGatewayShortBadge(
  status: RuntimeStatus,
  gatewayStatus?: GatewayStatus | null,
  liveTrialRemainingSecs?: number | null
): { label: string; tone: Tone; ipv6Warn: boolean; fault: boolean } {
  const ipv4 = gatewayStatus?.ipv4GatewayState ?? status.ipv4GatewayState ?? "disabled";
  const ipv6 = gatewayStatus?.ipv6Coverage ?? status.ipv6Coverage ?? "unverified";
  const trial = gatewayStatus?.pendingTrial ?? status.pendingTrial;
  const managedCount = gatewayStatus?.config.managedClients.length ?? 0;
  const ipv6Warn = ipv4 !== "disabled" && ipv6 !== "ipv4_only_confirmed";
  const trialSecs = trial
    ? (liveTrialRemainingSecs ?? Math.max(0, Math.ceil(trial.remainingSecs)))
    : null;

  // Fault states ALWAYS take precedence over (or accompany) pendingTrial so faults are never hidden.
  if (ipv4 === "fail_closed") {
    return {
      label: trialSecs !== null ? `故障阻断 · 试用 ${trialSecs}s` : "故障阻断",
      tone: "red",
      ipv6Warn,
      fault: true,
    };
  }
  if (ipv4 === "direct_fallback") {
    return {
      label: trialSecs !== null ? `故障直连 · 试用 ${trialSecs}s` : "故障直连",
      tone: "orange",
      ipv6Warn,
      fault: true,
    };
  }
  if (trialSecs !== null) {
    return { label: `试用 ${trialSecs}s`, tone: "orange", ipv6Warn, fault: false };
  }
  if (ipv4 === "proxy_active") {
    return {
      label: managedCount > 0 ? `已接管 ${managedCount} 项` : "已接管",
      tone: "green",
      ipv6Warn,
      fault: false,
    };
  }
  return { label: "未启用", tone: "gray", ipv6Warn: false, fault: false };
}

export function useGatewayShortBadge(
  status: RuntimeStatus,
  gatewayStatus?: GatewayStatus | null
): { label: string; tone: Tone; ipv6Warn: boolean; fault: boolean } {
  const trial = gatewayStatus?.pendingTrial ?? status.pendingTrial;
  const liveSecs = useTrialRemainingSecs(trial);
  return formatGatewayShortBadge(status, gatewayStatus, liveSecs);
}

interface LayeredHealthCardProps {
  status: RuntimeStatus;
  gatewayStatus: GatewayStatus | null;
  busy?: boolean;
  writeDisabled?: boolean;
  onRestartEngine?: () => void;
  onOpenGatewaySettings?: () => void;
}

/**
 * Strictly renders three independent health dimensions (never collapses them into a single ambiguous green dot):
 * 1) Data plane process (sing-box)
 * 2) IPv4 LAN Bypass Gateway state
 * 3) IPv6 coverage & partial takeover transparency
 */
export function LayeredHealthCard({
  status,
  gatewayStatus,
  busy,
  writeDisabled,
  onRestartEngine,
  onOpenGatewaySettings,
}: LayeredHealthCardProps) {
  const [ipv6GuideOpen, setIpv6GuideOpen] = useState(false);

  const dataPlane: DataPlaneState =
    gatewayStatus?.dataPlaneState ??
    status.dataPlaneState ??
    (status.engineRunning ? "running" : status.lastError ? "error" : "stopped");

  const ipv4State: Ipv4GatewayState =
    gatewayStatus?.ipv4GatewayState ?? status.ipv4GatewayState ?? "disabled";

  const ipv6Coverage: Ipv6CoverageState =
    gatewayStatus?.ipv6Coverage ?? status.ipv6Coverage ?? "unverified";

  const phase = gatewayStatus?.phase;
  const pendingTrial = gatewayStatus?.pendingTrial ?? status.pendingTrial;
  const liveTrialSecs = useTrialRemainingSecs(pendingTrial);
  const activeFallback = gatewayStatus?.activeFallback;
  const ipv6Report = gatewayStatus?.ipv6Report;

  // Dimension 1: Data plane
  const dpMeta: Record<DataPlaneState, { label: string; tone: Tone; dot: "green" | "orange" | "red" | "gray" }> = {
    running: { label: "运行中", tone: "green", dot: "green" },
    starting: { label: "启动/重载中", tone: "accent", dot: "orange" },
    degraded: { label: "健康降级", tone: "orange", dot: "orange" },
    stopped: { label: "已停止", tone: "gray", dot: "gray" },
    error: { label: "异常退出", tone: "red", dot: "red" },
  };
  const dp = dpMeta[dataPlane];
  const dpAbnormal = dataPlane === "error" || dataPlane === "degraded";
  const kernelVerifyText =
    gatewayStatus?.kernelVerified === true
      ? "SHA-256 校验通过"
      : gatewayStatus?.kernelVerified === false
        ? "内核校验未通过"
        : "SHA-256 检测中";

  // Dimension 2: IPv4 LAN bypass gateway — faults always surface alongside/above pendingTrial
  const trialSecsDisplay = liveTrialSecs ?? (pendingTrial ? Math.max(0, Math.ceil(pendingTrial.remainingSecs)) : 0);
  const ipv4Abnormal = ipv4State === "direct_fallback" || ipv4State === "fail_closed" || Boolean(pendingTrial);
  const ipv4Meta = (() => {
    if (ipv4State === "direct_fallback") {
      return {
        label: "故障直连告警中",
        extraTrialTag: pendingTrial ? `试用 ${trialSecsDisplay}s` : null,
        tone: "orange" as Tone,
        borderClass: "border-orange/60 border-l-[3px] border-l-orange bg-orange/[0.06]",
        detail: `正经原路由直连 + 备用 DNS；分流、重写与解密已失效${
          activeFallback?.startedAt ? `（始于 ${formatExactTime(activeFallback.startedAt)}）` : ""
        }${pendingTrial ? ` · 另有待确认网络变更，剩余 ${trialSecsDisplay} 秒自动回滚` : ""}`,
      };
    }
    if (ipv4State === "fail_closed") {
      const reason =
        phase === "stopped_fail_closed"
          ? "代理进程已手动停止，受管设备外网保持阻断；局域网管理与未受管设备正常"
          : "受管设备外网已阻断（防止静默直连泄漏）；局域网管理正常，未受管设备不受影响";
      return {
        label: "故障阻断中",
        extraTrialTag: pendingTrial ? `试用 ${trialSecsDisplay}s` : null,
        tone: "red" as Tone,
        borderClass: "border-red/50 border-l-[3px] border-l-red bg-red/[0.05]",
        detail: `${reason}${pendingTrial ? ` · 另有待确认网络变更，剩余 ${trialSecsDisplay} 秒自动回滚` : ""}`,
      };
    }
    if (pendingTrial) {
      return {
        label: "试用确认中",
        extraTrialTag: null,
        tone: "orange" as Tone,
        borderClass: "border-orange/45 border-l-[3px] border-l-orange",
        detail: `剩余 ${trialSecsDisplay} 秒自动回滚 · ${pendingTrial.summary || "待确认"}`,
      };
    }
    if (ipv4State === "proxy_active") {
      const iface = gatewayStatus?.config.lanInterface || "LAN";
      const clients = gatewayStatus?.config.managedClients.length ?? 0;
      return {
        label: "代理中",
        extraTrialTag: null,
        tone: "green" as Tone,
        borderClass: "",
        detail: `${iface} · 受管 ${clients} 个设备/网段 · 策略 ${formatFailurePolicyLabel(gatewayStatus?.config.failurePolicy)}`,
      };
    }
    return {
      label: "未启用",
      extraTrialTag: null,
      tone: "gray" as Tone,
      borderClass: "",
      detail: gatewayStatus?.gatewayHostReady
        ? "宿主已就绪，可在设置中配置单设备试用"
        : "旁路网关未启用（显式代理 / 本机 TUN 可独立使用）",
    };
  })();

  // Dimension 3: IPv6 coverage — NEVER claim dual-stack protected!
  const ipv6Abnormal = ipv4State !== "disabled" && ipv6Coverage !== "ipv4_only_confirmed";
  const ipv6Meta = (() => {
    if (ipv4State === "disabled") {
      return {
        label: "未启用旁路",
        tone: "gray" as Tone,
        borderClass: "",
        detail: "旁路网关未启用；单网卡旁路模式仅覆盖 IPv4，不接管 IPv6。",
      };
    }
    if (ipv6Coverage === "bypass_detected") {
      const peerCount = ipv6Report?.bypassPeers.length ?? 0;
      return {
        label: "部分接管 · 检测到 IPv6 绕行",
        tone: "orange" as Tone,
        borderClass: "border-orange/50 border-l-[3px] border-l-orange",
        detail: peerCount > 0
          ? `检测到局域网 IPv6 路由或 ${peerCount} 台受管设备持有全局/ULA IPv6 地址，IPv6 流量将绕过代理。`
          : "检测到局域网存在 IPv6 默认路由（RA/SLAAC），受管设备 IPv6 流量可能绕过代理。",
      };
    }
    if (ipv6Coverage === "ipv4_only_confirmed") {
      return {
        label: "仅 IPv4 已保护（已确认）",
        tone: "teal" as Tone,
        borderClass: "",
        detail: "未检测到局域网 IPv6 路由，且管理员已确认受管设备停用 IPv6（非双栈代理）。",
      };
    }
    return {
      label: "部分接管 · IPv6 未确认",
      tone: "orange" as Tone,
      borderClass: "border-orange/40 border-l-[3px] border-l-orange",
      detail: "仅 IPv4 流量受控；尚未确认受管终端是否关闭 IPv6，存在部分接管风险。",
    };
  })();

  return (
    <div className="space-y-2" aria-label="分层健康状态">
      <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-3">
        {/* 1. Data Plane Process */}
        <Card
          className={cn(
            "flex min-w-0 flex-col justify-between gap-2 p-3.5",
            dpAbnormal ? "border-l-[3px] border-l-red max-lg:order-1 lg:order-none" : "max-lg:order-4 lg:order-none"
          )}
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <Cpu className="size-4 shrink-0 text-secondary" aria-hidden="true" />
              <span className="truncate text-xs font-semibold text-primary">代理进程（sing-box）</span>
            </div>
            <Tag tone={dp.tone}>
              <span className="inline-flex items-center gap-1.5">
                {dataPlane === "starting" ? (
                  <Loader2 className="size-3 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                ) : dataPlane === "running" ? (
                  <span className="running-dot inline-block size-1.5 rounded-full bg-green" />
                ) : (
                  <StatusDot tone={dp.dot} />
                )}
                {dp.label}
              </span>
            </Tag>
          </div>
          <p className="text-caption leading-relaxed text-secondary">
            {gatewayStatus?.lastError
              ? gatewayStatus.lastError
              : status.kernel.version || gatewayStatus?.kernelVersion
                ? `内核 ${gatewayStatus?.kernelVersion || status.kernel.version} · ${kernelVerifyText}`
                : "等待数据面状态上报"}
          </p>
          {(dataPlane === "error" || dataPlane === "degraded") && onRestartEngine && (
            <div className="pt-0.5">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy || writeDisabled}
                onClick={onRestartEngine}
                icon={<RotateCw className="size-3" />}
              >
                受控重启
              </Button>
            </div>
          )}
        </Card>

        {/* 2. IPv4 LAN Bypass Gateway */}
        <Card
          className={cn(
            "flex min-w-0 flex-col justify-between gap-2 p-3.5",
            ipv4Meta.borderClass,
            ipv4Abnormal ? "max-lg:order-2 lg:order-none" : "max-lg:order-5 lg:order-none"
          )}
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              {ipv4State === "direct_fallback" || ipv4State === "fail_closed" ? (
                <ShieldAlert className={cn("size-4 shrink-0", ipv4State === "fail_closed" ? "text-red-fg" : "text-orange-fg")} aria-hidden="true" />
              ) : (
                <Network className="size-4 shrink-0 text-secondary" aria-hidden="true" />
              )}
              <span className="truncate text-xs font-semibold text-primary">IPv4 旁路网关</span>
            </div>
            <div className="flex flex-wrap items-center gap-1">
              <Tag tone={ipv4Meta.tone}>{ipv4Meta.label}</Tag>
              {ipv4Meta.extraTrialTag && <Tag tone="orange">{ipv4Meta.extraTrialTag}</Tag>}
            </div>
          </div>
          <p className="text-caption leading-relaxed text-secondary tabular-nums">{ipv4Meta.detail}</p>
          {onOpenGatewaySettings && (
            <div className="pt-0.5">
              <Button size="sm" variant="plain" className="-ml-2 text-accent-fg!" onClick={onOpenGatewaySettings}>
                管理网关与流量入口
              </Button>
            </div>
          )}
        </Card>

        {/* 3. IPv6 Coverage */}
        <Card
          className={cn(
            "flex min-w-0 flex-col justify-between gap-2 p-3.5",
            ipv6Meta.borderClass,
            ipv6Abnormal ? "max-lg:order-3 lg:order-none" : "max-lg:order-6 lg:order-none"
          )}
        >
          <div className="flex items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              {ipv6Coverage === "ipv4_only_confirmed" ? (
                <ShieldCheck className="size-4 shrink-0 text-teal-fg" aria-hidden="true" />
              ) : ipv4State !== "disabled" ? (
                <AlertTriangle className="size-4 shrink-0 text-orange-fg" aria-hidden="true" />
              ) : (
                <Globe className="size-4 shrink-0 text-secondary" aria-hidden="true" />
              )}
              <span className="truncate text-xs font-semibold text-primary">IPv6 覆盖</span>
            </div>
            <Tag tone={ipv6Meta.tone}>{ipv6Meta.label}</Tag>
          </div>
          <p className="text-caption leading-relaxed text-secondary">{ipv6Meta.detail}</p>
          <div className="pt-0.5">
            <Button
              size="sm"
              variant="plain"
              aria-expanded={ipv6GuideOpen}
              className="-ml-2 text-accent-fg!"
              onClick={() => setIpv6GuideOpen((v) => !v)}
              icon={<ChevronDown className={cn("size-3 transition-transform", ipv6GuideOpen && "rotate-180")} />}
            >
              查看 IPv6 处理指引
            </Button>
          </div>
        </Card>
      </div>

      {ipv6GuideOpen && (
        <Card className="space-y-2 border-orange/30 bg-surface-subtle p-3.5 text-xs">
          <div className="font-semibold text-primary">单网卡旁路网关 · IPv6 边界与防绕行指引</div>
          <p className="leading-relaxed text-secondary">
            当前旁路模式仅代理受管设备的 <strong>IPv4</strong> 流量。如果局域网主路由仍在广播 IPv6 RA / DHCPv6，支持双栈的手机或电脑会优先通过 IPv6 直连外网，从而绕过分流规则与保护策略（属于「部分接管」，切勿误认为双栈已受保护）。
          </p>
          {ipv6Report && (ipv6Report.lanGlobalAddresses.length > 0 || ipv6Report.bypassPeers.length > 0) && (
            <div className="space-y-1 rounded-md border border-outline bg-field p-2.5 font-mono text-caption">
              {ipv6Report.hasLanDefaultRoute && (
                <div className="text-orange-fg">• 检测到 LAN 接口存在 IPv6 默认路由</div>
              )}
              {ipv6Report.lanGlobalAddresses.length > 0 && (
                <div>• 本机全局/ULA 地址：{ipv6Report.lanGlobalAddresses.join(", ")}</div>
              )}
              {ipv6Report.bypassPeers.map((peer) => (
                <div key={peer.mac} className="text-orange-fg">
                  • 受管设备 {peer.ipv4} ({peer.mac}) 持有 IPv6：{peer.ipv6Addresses.join(", ")}
                </div>
              ))}
            </div>
          )}
          <ul className="list-disc space-y-1 pl-4 text-caption text-secondary">
            <li>方案 A（单台试用推荐）：在受管客户端网络设置中将 IPv6 设为「仅本地链路 / 关闭」。</li>
            <li>方案 B（整网部署）：在原主路由的 LAN/IPv6 设置中暂停对受管网段下发 IPv6 RA / DHCPv6 前缀。</li>
            <li>确认无 IPv6 绕行后，可在「设置 → 网关与流量入口」中勾选人工确认以更新为「仅 IPv4 已保护」。</li>
          </ul>
        </Card>
      )}
    </div>
  );
}
