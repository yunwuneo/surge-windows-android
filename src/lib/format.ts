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
    hysteria2: "Hysteria2",
    tuic: "TUIC v5",
    wireguard: "WireGuard",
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
