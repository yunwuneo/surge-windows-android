import type { ExternalResourceRefreshResult } from "../types/surge";

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatSpeed(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const mins = Math.floor(ms / 60_000);
  const secs = Math.floor((ms % 60_000) / 1000);
  return `${mins}m ${secs}s`;
}

export function formatProtocolLabel(proto: string | { unsupported: string }): string {
  if (typeof proto === "object" && proto !== null && "unsupported" in proto) {
    return proto.unsupported.toUpperCase();
  }
  const map: Record<string, string> = {
    shadowsocks: "Shadowsocks",
    trojan: "Trojan",
    vmess: "VMess",
    vless: "VLESS",
    hysteria2: "Hysteria2",
    tuic: "TUIC v5",
    wireguard: "WireGuard",
    shadowtls: "ShadowTLS",
    ssh: "SSH",
    http: "HTTP",
    https: "HTTPS",
    socks5: "SOCKS5",
    socks5tls: "SOCKS5-TLS",
    anytls: "AnyTLS",
    direct: "DIRECT",
    reject: "REJECT",
  };
  return map[String(proto).toLowerCase()] ?? String(proto).toUpperCase();
}

export function formatTimeClock(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString("zh-CN", { hour12: false });
  } catch {
    return iso;
  }
}


const SECRET_PATH_KEYS = new Set([
  "sub", "subscribe", "subscription", "link", "token", "api", "key", "secret", "auth",
  "pass", "password", "apikey", "api-key", "s", "u", "d", "feed", "profile", "download",
]);
const SECRET_QUERY_KEY = /token|key|auth|secret|pass|pwd|sig|code|uuid|access|ticket|sid|cookie/i;

function decodeUrlPart(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function sanitizeRemoteUrl(raw: string): string {
  const value = raw.trim();
  if (!value || value === "远程资源" || /^[\/\\]/.test(value)) return "远程资源";

  try {
    const hasScheme = /^[a-z][a-z\d+.-]*:/i.test(value) && !/^[^/:]+:\d+(?:[/?#]|$)/.test(value);
    const url = new URL(hasScheme ? value : `https://${value}`);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "远程资源";
    const querySecrets = Array.from(url.searchParams).flatMap(([key, value]) =>
      value.length >= (SECRET_QUERY_KEY.test(key) ? 4 : 8) ? [value] : []
    );
    const secrets = [url.username, url.password, url.hash.slice(1), url.search.slice(1), ...querySecrets]
      .filter(Boolean)
      .flatMap((part) => [part, decodeUrlPart(part)]);
    let afterSecretKey = false;
    const segments = url.pathname.split("/").filter(Boolean).map((segment) => {
      const decoded = decodeUrlPart(segment);
      const stem = decoded.split(".").slice(0, -1).join(".") || decoded;
      const mixed = /[a-z]/i.test(stem) && /\d/.test(stem);
      const sensitive = afterSecretKey || stem.length >= 16 || (stem.length >= 10 && mixed) ||
        /[%=@:;]/.test(segment) || secrets.some((secret) => segment.includes(secret) || decoded.includes(secret));
      if (!/^v[1-9]$/i.test(decoded)) afterSecretKey = SECRET_PATH_KEYS.has(decoded.toLowerCase());
      return sensitive ? "•••" : segment;
    });
    return [url.host, ...segments].join("/");
  } catch {
    return "远程资源";
  }
}

export function sanitizeRemoteText(text: string): string {
  return text.replace(/https?:\/\/[^\s<>"'，。；）（]+/gi, (url) => {
    let end = url.length;
    let parentheses = url.split(")").length - url.split("(").length;
    let brackets = url.split("]").length - url.split("[").length;
    while (end > 0) {
      const last = url[end - 1];
      if (last === ")" && parentheses > 0) parentheses--;
      else if (last === "]" && brackets > 0) brackets--;
      else if (last !== ",") break;
      end--;
    }
    return sanitizeRemoteUrl(url.slice(0, end)) + url.slice(end);
  });
}

const MASKED_HEADER = "••••••••";

export function isSensitiveHttpHeader(name: string): boolean {
  return /^(?:authorization|proxy-authorization|cookie|set-cookie)$/i.test(name) || /token|secret|api-key/i.test(name);
}

export function sanitizeInspectionText(text: string): string {
  const safeUrls = sanitizeRemoteText(text.replace(/https?\\?\??:\\?\/\\?\//gi, (prefix) =>
    prefix.replaceAll("\\", "").replace("?", "")
  ));
  return maskInspectionFields(safeUrls);
}

function maskInspectionFields(text: string): string {
  return text
    .replace(/(?<![?&])\b(proxy-authorization|authorization|set-cookie|cookie|[\w-]*(?:token|secret|api-key)[\w-]*)["']?\s*[:=]\s*[^\r\n]*/gi, "$1: " + MASKED_HEADER)
    .replace(/\b(bearer|basic)\s+[\w+/_=.~-]+/gi, "$1 " + MASKED_HEADER)
    .replace(/([?&][^=\s"'<>?&#]+)=[^&\s"'<>#]*/g, "$1=•••");
}

export function sanitizeInspectionPattern(pattern: string): string {
  const credentials = /(https?\\?\??:\\?\/\\?\/)[^\s/<>"']+@/gi;
  // Keep the rule's anchors, escape sequences, and group syntax readable.
  const segments = pattern.replace(credentials, "$1•••@").split(/(\\?\/)/);
  let afterSecretKey = false;
  const safeSegments = segments.map((segment, index) => {
    if (index % 2 !== 0 || !segment) return segment;
    const nextAfterSecretKey = SECRET_PATH_KEYS.has(segment.toLowerCase());
    const literal = /^([\w%~.-]+)(\$?)$/.exec(segment);
    const path = index > 0 && segments[index - 2] !== "";
    const stem = literal?.[1];
    const secret = path && stem && (afterSecretKey || stem.length >= 16 ||
      (stem.length >= 10 && /[a-z]/i.test(stem) && /\d/.test(stem)));
    if (!/^v[1-9]$/i.test(segment)) afterSecretKey = nextAfterSecretKey;
    return secret ? "•••" + literal[2] : segment;
  });
  return maskInspectionFields(safeSegments.join(""));
}

export function sanitizeInspectionUrl(raw: string): string {
  const scheme = /^https?:\/\//i.exec(raw)?.[0];
  if (scheme) {
    const label = sanitizeRemoteUrl(raw);
    return label === "远程资源" ? label : scheme + label;
  }
  if (raw.startsWith("//")) return "//" + sanitizeRemoteUrl("https:" + raw);

  const host = "preview.invalid";
  const relative = raw.replaceAll("\\", "/");
  const label = sanitizeRemoteUrl("https://" + host + "/" + relative);
  const path = label.slice(host.length);
  if (relative.startsWith("/")) return path || "/";
  return path.slice(1) || "—";
}

export function formatScriptPhase(hook: string): string {
  if (hook === "request" || hook === "http-request") return "REQ";
  if (hook === "response" || hook === "http-response") return "RESP";
  return sanitizeInspectionText(hook);
}

export function formatFingerprint(fingerprint: string): string {
  return fingerprint.length > 24 ? fingerprint.slice(0, 12) + "…" + fingerprint.slice(-8) : fingerprint;
}

export function sanitizeRemoteRule(raw: string): string {
  const match = /^\s*(RULE-SET|DOMAIN-SET)\s*,\s*(?:"([^"]*)"|'([^']*)'|([^,]*))(?:,\s*([^,]*))?/i.exec(raw);
  if (!match) return sanitizeRemoteText(raw);
  const [, kind, quoted, singleQuoted, unquoted, policy] = match;
  const pattern = (quoted ?? singleQuoted ?? unquoted).trim();
  if (kind.toUpperCase() === "RULE-SET" && pattern.toUpperCase() === "LAN") return sanitizeRemoteText(raw);
  return [kind, sanitizeRemoteUrl(pattern), policy && sanitizeRemoteText(policy)].filter(Boolean).join(", ");
}

export function formatRelativeTime(iso: string | null | undefined, nowMs = Date.now()): string {
  const parsed = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(parsed)) return "—";
  const minutes = Math.floor((nowMs - parsed) / 60_000);
  if (minutes < 1) return "刚刚";
  if (minutes < 60) return `${minutes} 分钟前`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)} 小时前`;
  return `${Math.floor(minutes / 1440)} 天前`;
}

const EXACT_TIME = new Intl.DateTimeFormat("sv-SE", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

export function formatExactTime(iso: string | null | undefined): string {
  const parsed = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(parsed) ? EXACT_TIME.format(parsed) : "—";
}

export function formatInterval(secs: number | null | undefined): string {
  if (secs == null || !Number.isFinite(secs) || secs <= 0) return "—";
  if (secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs > 60 && secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

export interface RefreshFeedback {
  tone: "green" | "gray" | "orange" | "red";
  message: string;
}

export function buildRefreshFeedback(result: ExternalResourceRefreshResult): RefreshFeedback | null {
  const { trigger, checkedCount, updatedCount, notModifiedCount, fallbackCount, errorCount, reloaded, reloadError } = result;

  if (reloadError || errorCount || fallbackCount) {
    const parts: string[] = [];
    if (updatedCount) parts.push(`已更新 ${updatedCount} 项`);
    if (notModifiedCount) parts.push(`${notModifiedCount} 项无变更（304）`);
    if (fallbackCount) parts.push(`${fallbackCount} 项缓存回退`);
    if (errorCount) parts.push(`${errorCount} 项更新失败`);
    const reload = reloadError ? `热重载失败：${sanitizeRemoteText(reloadError)}` : reloaded ? "已热重载" : "";
    const message = [parts.join("，"), reload].filter(Boolean).join(" · ");
    return { tone: reloadError || errorCount ? "red" : "orange", message };
  }

  if (updatedCount) {
    const unchanged = notModifiedCount ? `，${notModifiedCount} 项无变更（304）` : "";
    const reload = reloaded ? " · 已热重载" : "";
    return { tone: "green", message: `已更新 ${updatedCount} 项${unchanged}${reload}` };
  }

  if (!trigger.startsWith("manual-")) return null;
  return {
    tone: "gray",
    message: checkedCount ? `全部 ${checkedCount} 项无变更（304），沿用本地缓存` : "没有可刷新的外部资源",
  };
}
