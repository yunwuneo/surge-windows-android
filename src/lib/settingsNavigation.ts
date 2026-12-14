export const SETTINGS_SECTIONS = [
  { value: "general", label: "常规与启动", keywords: "launch startup theme dashboard telemetry privacy diagnostics 首页 外观 遥测 诊断 隐私 日志" },
  { value: "network", label: "网络与代理", keywords: "network proxy tun wintun http socks5 terminal 终端 管理员" },
  { value: "dns", label: "DNS 与 Hosts", keywords: "dns doh dot doq host 域名 解析" },
  { value: "sync", label: "测速与同步", keywords: "test sync managed 托管 备份 订阅 配置" },
  { value: "capture", label: "抓包与捕获", keywords: "capture mitm body http 解密 证书 主机名" },
  { value: "about", label: "内核与关于", keywords: "kernel about sing-box geoip version shortcuts 快捷键 更新 disclaimer notice welcome 免责 声明 非官方 欢迎 许可" },
] as const;

export type SettingsSection = typeof SETTINGS_SECTIONS[number]["value"];
