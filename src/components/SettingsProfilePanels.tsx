import { useMemo, useState } from "react";
import { Copy, Plus, Shield, X } from "lucide-react";
import { useCapabilities } from "../lib/capabilities";
import { formatEndpoint } from "../lib/captureExport";
import { sanitizeInspectionText } from "../lib/format";
import type { GeneralConfig, MitmConfig, RuntimeStatus } from "../types/surge";
import { Banner, Button, Field, GroupedList, Row, Section, Select, Switch, Tag, TextField, useToast } from "./ui";

export const GENERAL_KEYS = {
  httpListen: "http-listen", socks5Listen: "socks5-listen", ipv6: "ipv6", loglevel: "loglevel",
  skipProxy: "skip-proxy", tunIncludedRoutes: "tun-included-routes", tunExcludedRoutes: "tun-excluded-routes",
  dnsServers: "dns-server", encryptedDnsServers: "encrypted-dns-server",
  internetTestUrl: "internet-test-url", proxyTestUrl: "proxy-test-url", testTimeoutSecs: "test-timeout",
} as const;
export const MITM_KEYS = { h2: "h2", tcpConnection: "tcp-connection", skipServerCertVerify: "skip-server-cert-verify", hostnames: "hostname" } as const;

export type GeneralDraft = Omit<Pick<GeneralConfig, keyof typeof GENERAL_KEYS>, "testTimeoutSecs"> & { testTimeoutSecs: string };
export type MitmDraft = Pick<MitmConfig, keyof typeof MITM_KEYS>;
export type HostMapping = { pattern: string; value: string };
type Edit<T> = <K extends keyof T>(key: K, value: T[K]) => void;

const DNS_PRESETS = [
  ["阿里 223.5.5.5", "223.5.5.5"], ["腾讯 119.29.29.29", "119.29.29.29"],
  ["114.114.114.114", "114.114.114.114"], ["system", "system"],
];
const DOH_PRESETS = [
  ["Cloudflare DoH", "https://cloudflare-dns.com/dns-query"],
  ["Google DoH", "https://dns.google/dns-query"],
  ["Quad9 DoH", "https://dns.quad9.net/dns-query"],
  ["AliDNS DoH", "https://dns.alidns.com/dns-query"],
  ["DNSPod DoH", "https://doh.pub/dns-query"],
];
const TEST_PRESETS = [
  ["Cloudflare 204", "https://cp.cloudflare.com/generate_204"],
  ["gstatic 204", "https://www.gstatic.com/generate_204"],
  ["Apple Captive", "http://captive.apple.com/hotspot-detect.html"],
];

export function Chips({ label, entries, onChange, presets, exclusions, placeholder = "用逗号或空格批量添加", display = (value) => value }: {
  label: string;
  entries: string[];
  onChange: (entries: string[]) => void;
  presets?: string[][];
  exclusions?: boolean;
  placeholder?: string;
  display?: (value: string) => string;
}) {
  const [input, setInput] = useState("");
  const add = () => {
    const additions = input.split(/[\s,，;；]+/).filter(Boolean);
    if (additions.some((value) => /^[#"]|^\/\//.test(value))) return;
    onChange([...new Set([...entries, ...additions])]);
    setInput("");
  };
  return (
    <div className="space-y-2 px-3.5 py-2.5">
      <p className="text-xs font-medium">{label}</p>
      {entries.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label={label}>
          {entries.map((value, index) => (
            <li key={index} className="flex min-w-0 items-center gap-0.5">
              <Tag mono tone={exclusions ? value.startsWith("-") ? "orange" : "teal" : "gray"} title={display(value)}>{display(value)}</Tag>
              <Button variant="plain" square aria-label={"移除 " + display(value)} icon={<X className="size-3" />}
                onClick={() => onChange(entries.filter((_, i) => i !== index))} />
            </li>
          ))}
        </ul>
      )}
      <div className="flex items-center gap-2">
        <TextField className="min-w-0 flex-1" mono aria-label={"添加" + label} placeholder={placeholder}
          value={input} onChange={(event) => setInput(event.target.value)} onKeyDown={(event) => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing) {
              event.preventDefault();
              add();
            }
          }} />
        <Button size="md" disabled={!input.trim()} icon={<Plus className="size-3" />} onClick={add}>添加</Button>
      </div>
      {presets && <div className="flex flex-wrap gap-1.5">
        {presets.map(([name, value]) => (
          <Button key={value} pill active={entries.includes(value)} aria-pressed={entries.includes(value)}
            onClick={() => onChange(entries.includes(value) ? entries.filter((entry) => entry !== value) : [...entries, value])}>{name}</Button>
        ))}
      </div>}
    </div>
  );
}

function SettingSwitch({ label, sub, checked, onChange, disabled }: {
  label: string; sub?: string; checked: boolean; onChange: () => void; disabled?: boolean;
}) {
  return <Row label={label} sub={sub} trailing={<Switch label={label} checked={checked} onChange={onChange} disabled={disabled} />} />;
}

export function parseListener(address: string): { host: string; port: number } | null {
  const match = /^(\[[^\]]+\]|[^:\s]+):(\d+)$/.exec(address.trim());
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) return null;
  try {
    const url = new URL("http://" + address.trim());
    if (url.username || url.password || url.pathname !== "/" || url.search || url.hash || /[\\/?#@;]/.test(match[1])) return null;
    return { host: match[1], port: Number(match[2]) };
  } catch {
    return null;
  }
}

function TerminalProxy({ listen }: { listen: string }) {
  const showToast = useToast();
  const parsed = parseListener(listen);
  const host = parsed?.host === "0.0.0.0" ? "127.0.0.1" : parsed?.host === "[::]" ? "[::1]" : parsed?.host;
  const validHost = host && /^[A-Za-z\d.:[\]-]+$/.test(host);
  const url = validHost && parsed ? "http://" + formatEndpoint(host, parsed.port) : "";
  const snippets = [
    ["PowerShell", '$env:HTTP_PROXY="' + url + '"; $env:HTTPS_PROXY="' + url + '"'],
    ["CMD", 'set "HTTP_PROXY=' + url + '" && set "HTTPS_PROXY=' + url + '"'],
    ["Bash / Git Bash", "export http_proxy='" + url + "' https_proxy='" + url + "'"],
  ];
  const copy = async (name: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast({ tone: "success", message: "已复制 " + name + " 代理命令" });
    } catch {
      showToast({ tone: "error", message: "无法复制终端代理命令" });
    }
  };
  return (
    <Section title="终端代理" footer="命令使用当前生效的混合代理地址，仅设置当前终端的环境变量。">
      <GroupedList>
        {url ? snippets.map(([label, text]) => (
          <div key={label} className="flex min-w-0 items-center justify-between gap-3 px-3.5 py-2">
            <div className="min-w-0">
              <p className="text-xs font-medium">{label}</p>
              <code className="block text-caption wrap-anywhere text-secondary select-text">{text}</code>
            </div>
            <Button icon={<Copy className="size-3" />} aria-label={"复制 " + label + " 代理命令"} onClick={() => void copy(label, text)}>复制</Button>
          </div>
        )) : <p className="px-3.5 py-2 text-xs text-secondary">暂无可用的混合代理地址</p>}
      </GroupedList>
    </Section>
  );
}

export function NetworkSettings({ values, edit, status, compiledJson }: {
  values: GeneralDraft; edit: Edit<GeneralDraft>; status: RuntimeStatus; compiledJson?: string;
}) {
  const capabilities = useCapabilities();
  const mixed = parseListener(values.httpListen);
  const lan = mixed?.host === "0.0.0.0" || mixed?.host === "[::]";
  const logs = ["verbose", "info", "notify", "warning"];
  const mixedBinding = useMemo(() => {
    try {
      const inbounds: Array<{ tag?: string; listen?: string }> = JSON.parse(compiledJson ?? "{}").inbounds ?? [];
      return inbounds.find(({ tag }) => tag === "mixed-in")?.listen;
    } catch {
      return undefined;
    }
  }, [compiledJson]);
  const pendingLanBinding = lan && mixedBinding === "127.0.0.1";
  return (
    <>
      <Section title="监听与日志">
        <GroupedList>
          <div className="grid gap-3 px-3.5 py-2.5 sm:grid-cols-2">
            <Field label="HTTP / Mixed 监听地址">
              <TextField mono value={values.httpListen} placeholder="127.0.0.1:6152" onChange={(event) => edit("httpListen", event.target.value)} />
            </Field>
            <Field label="SOCKS5 监听地址">
              <TextField mono value={values.socks5Listen} placeholder="主机:端口" onChange={(event) => edit("socks5Listen", event.target.value)} />
            </Field>
          </div>
          <SettingSwitch label="允许局域网连接" sub="将 HTTP / Mixed 监听地址切换为 0.0.0.0" checked={lan}
            onChange={() => edit("httpListen", (lan ? "127.0.0.1" : "0.0.0.0") + ":" + (mixed?.port ?? parseListener(status.mixedListen)?.port ?? 6152))} />
          {pendingLanBinding && <p className="px-3.5 py-2 text-xs text-orange-fg">
            当前编译结果仍绑定 127.0.0.1。局域网连接需要内核支持绑定所配置的地址。
          </p>}
          <SettingSwitch label="IPv6" checked={values.ipv6} onChange={() => edit("ipv6", !values.ipv6)} />
          <Row label="日志级别" trailing={
            <Select className="w-32" aria-label="日志级别" value={values.loglevel} onChange={(event) => edit("loglevel", event.target.value)}>
              {[...new Set([values.loglevel, ...logs])].filter(Boolean).map((value) => <option key={value}>{value}</option>)}
            </Select>
          } />
        </GroupedList>
      </Section>
      {capabilities.features.systemProxy && (
        <Section title="系统代理绕过" footer="10.0.0.0/8、172.16.0.0/12 和 192.168.0.0/16 保存后由系统代理转换为 WinInet 通配符。">
          <GroupedList><Chips label="skip-proxy" entries={values.skipProxy} onChange={(entries) => edit("skipProxy", entries)} /></GroupedList>
        </Section>
      )}
      <Section title={capabilities.features.systemProxy ? "增强模式 · WinTun" : "本机 TUN 路由"}>
        <GroupedList>
          <Chips label="包含路由" entries={values.tunIncludedRoutes} onChange={(entries) => edit("tunIncludedRoutes", entries)} />
          <Chips label="排除路由" entries={values.tunExcludedRoutes} onChange={(entries) => edit("tunExcludedRoutes", entries)} />
        </GroupedList>
      </Section>
      <TerminalProxy listen={status.mixedListen} />
    </>
  );
}

export function DnsSettings({ values, edit, hosts, onHosts, onEditConfig }: {
  values: GeneralDraft; edit: Edit<GeneralDraft>; hosts: HostMapping[];
  onHosts: (entries: HostMapping[]) => void; onEditConfig: () => void;
}) {
  const [host, setHost] = useState({ pattern: "", value: "" });
  const addHost = () => {
    if (!host.pattern.trim() || !host.value.trim()) return;
    onHosts([...hosts, { pattern: host.pattern.trim(), value: host.value.trim() }]);
    setHost({ pattern: "", value: "" });
  };
  return (
    <>
      <Section title="上游 DNS">
        <GroupedList>
          <Chips label="传统 DNS" entries={values.dnsServers} onChange={(entries) => edit("dnsServers", entries)} presets={DNS_PRESETS} />
          <Chips label="加密 DNS · DoH / DoT / DoQ" entries={values.encryptedDnsServers} onChange={(entries) => edit("encryptedDnsServers", entries)}
            presets={DOH_PRESETS} display={sanitizeInspectionText} />
        </GroupedList>
      </Section>
      <Section title="[Host] 静态映射" action={<Button onClick={onEditConfig}>在 .conf 中编辑</Button>}>
        <GroupedList>
          {hosts.map((entry, index) => (
            <div
              key={index}
              className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 px-3.5 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:py-1.5"
            >
              <TextField
                className="col-span-2 sm:col-span-1"
                mono
                aria-label={"第 " + (index + 1) + " 行域名"}
                value={entry.pattern}
                onChange={(event) => onHosts(hosts.map((item, i) => i === index ? { ...item, pattern: event.target.value } : item))}
              />
              <TextField
                mono
                aria-label={"第 " + (index + 1) + " 行映射目标"}
                value={entry.value}
                onChange={(event) => onHosts(hosts.map((item, i) => i === index ? { ...item, value: event.target.value } : item))}
              />
              <Button variant="plain" square aria-label={"移除 " + entry.pattern} icon={<X className="size-3" />}
                onClick={() => onHosts(hosts.filter((_, i) => i !== index))} />
            </div>
          ))}
          <form
            className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2 px-3.5 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
            onSubmit={(event) => { event.preventDefault(); addHost(); }}
          >
            <TextField
              className="col-span-2 sm:col-span-1"
              mono
              aria-label="域名或通配符"
              placeholder="域名或通配符"
              value={host.pattern}
              onChange={(event) => setHost({ ...host, pattern: event.target.value })}
            />
            <TextField
              mono
              aria-label="IP 或 server 地址"
              placeholder="IP 或 server:x.x.x.x"
              value={host.value}
              onChange={(event) => setHost({ ...host, value: event.target.value })}
            />
            <Button size="md" type="submit" disabled={!host.pattern.trim() || !host.value.trim()}>添加</Button>
          </form>
        </GroupedList>
      </Section>
      <Banner tone="gray">
        精确 IP 映射由 sing-box 的 hosts DNS 处理，通配符使用预定义应答。使用 server: 为匹配的域名指定上游。
      </Banner>
    </>
  );
}

export function ProbeSettings({ values, edit }: { values: GeneralDraft; edit: Edit<GeneralDraft> }) {
  return (
    <Section title="连通性测试">
      <GroupedList>
        <div className="grid gap-3 px-3.5 py-2.5 sm:grid-cols-2">
          <Field label="连通性测试 URL">
            <TextField mono type="url" value={values.internetTestUrl} onChange={(event) => edit("internetTestUrl", event.target.value)} />
          </Field>
          <Field label="代理节点测速 URL">
            <TextField mono type="url" value={values.proxyTestUrl} onChange={(event) => edit("proxyTestUrl", event.target.value)} />
          </Field>
          <div className="flex flex-wrap gap-1.5 sm:col-start-2">
            {TEST_PRESETS.map(([label, url]) => <Button key={url} pill active={values.proxyTestUrl === url}
              aria-pressed={values.proxyTestUrl === url} onClick={() => edit("proxyTestUrl", url)}>{label}</Button>)}
          </div>
        </div>
        <div className="flex items-center gap-3 px-3.5 py-2.5">
          <label className="flex min-w-0 flex-1 items-center gap-3 text-xs">测速超时
            <input type="range" min={1} max={60} className="min-w-0 flex-1 accent-accent" value={Number(values.testTimeoutSecs) || 1}
              onChange={(event) => edit("testTimeoutSecs", event.target.value)} />
          </label>
          <TextField className="w-20" mono aria-label="测速超时（秒）" type="number" min={1} max={60}
            value={values.testTimeoutSecs} onChange={(event) => edit("testTimeoutSecs", event.target.value)} />
          <span className="text-xs text-secondary">秒</span>
        </div>
      </GroupedList>
    </Section>
  );
}

export function MitmProfileSettings({ values, edit }: { values: MitmDraft; edit: Edit<MitmDraft> }) {
  return (
    <Section title="[MITM] 解密参数">
      <GroupedList>
        <SettingSwitch label="HTTP/2 解密" checked={values.h2} onChange={() => edit("h2", !values.h2)} />
        <SettingSwitch label="解密非标准 TCP 端口" sub="tcp-connection" checked={values.tcpConnection}
          onChange={() => edit("tcpConnection", !values.tcpConnection)} />
        <SettingSwitch label="跳过服务器证书校验" sub="skip-server-cert-verify" checked={values.skipServerCertVerify}
          onChange={() => edit("skipServerCertVerify", !values.skipServerCertVerify)} />
        <div className="px-3.5 py-2"><Banner tone="orange" icon={<Shield className="size-3.5" />}>
          跳过校验会接受不受信任的服务器证书，可能掩盖连接被篡改的风险。
        </Banner></div>
        <Chips label="主机名（hostname）" entries={values.hostnames} exclusions onChange={(entries) => edit("hostnames", entries)} />
      </GroupedList>
    </Section>
  );
}
