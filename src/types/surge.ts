export type OutboundMode = "rule" | "global" | "direct";
export type RequestStatus = "active" | "completed" | "rejected";
export type NavTab = "overview" | "requests" | "policies" | "rules" | "profiles";

export interface SystemProxyState {
  enabled: boolean;
  server: string;
  bypass: string;
}

export interface KernelStatus {
  installed: boolean;
  binaryPath: string | null;
  version: string | null;
  geoipSrsInstalled: boolean;
}

export interface RuntimeStatus {
  engineRunning: boolean;
  demoMode: boolean;
  outboundMode: OutboundMode;
  systemProxy: SystemProxyState;
  tunEnabled: boolean;
  isElevated: boolean;
  platform: string;
  activeProfileName: string;
  mixedListen: string;
  controllerAddr: string;
  kernel: KernelStatus;
  lastError: string | null;
  selectedPolicies: Record<string, string>;
}

export interface TrafficPoint {
  timestampMs: number;
  uploadBps: number;
  downloadBps: number;
}

export interface TrackedRequest {
  id: string;
  targetHost: string;
  targetIp: string | null;
  targetPort: number;
  network: string;
  processName: string;
  processPath: string | null;
  policyChain: string[];
  finalNode: string;
  matchedRuleRaw: string;
  matchedRuleLine: number | null;
  matchedRuleSource: string;
  uploadBytes: number;
  downloadBytes: number;
  startTime: string;
  endTime: string | null;
  durationMs: number;
  status: RequestStatus;
  simulated: boolean;
}

export interface TelemetrySnapshot {
  uploadBps: number;
  downloadBps: number;
  totalUploadBytes: number;
  totalDownloadBytes: number;
  activeConnections: number;
  history: TrafficPoint[];
  requests: TrackedRequest[];
  nodeDelaysMs: Record<string, number | null>;
}

export interface ProxyNode {
  name: string;
  protocol: string | { unsupported: string };
  server: string;
  port: number;
  params: Record<string, string>;
  lineNumber: number;
  source: string;
}

export interface ProxyGroup {
  name: string;
  kind: "select" | "url-test" | "fallback" | "load-balance" | "smart" | "subnet";
  proxies: string[];
  includeOtherGroups: string[];
  policyPath: string | null;
  policyRegexFilter: string | null;
  testUrl: string | null;
  intervalSecs: number | null;
  toleranceMs: number | null;
  lineNumber: number;
  source: string;
}

export interface SurgeRule {
  id: number;
  lineNumber: number;
  raw: string;
  source: string;
  kind: string;
  pattern: string;
  policy: string;
  noResolve: boolean;
  options: string[];
}

export interface SgModuleMeta {
  name: string;
  desc: string;
  category: string | null;
  defaultArguments: Record<string, string>;
}

export interface ParseDiagnostic {
  severity: "info" | "warning" | "error";
  lineNumber: number;
  section: string;
  message: string;
}

export interface GeneralConfig {
  loglevel: string;
  dnsServers: string[];
  encryptedDnsServers: string[];
  skipProxy: string[];
  ipv6: boolean;
  httpListen: string;
  socks5Listen: string;
  internetTestUrl: string;
  proxyTestUrl: string;
  testTimeoutSecs: number;
  tunIncludedRoutes: string[];
  tunExcludedRoutes: string[];
}

export interface SurgeConfig {
  managed: { url: string; intervalSecs: number | null; strict: boolean } | null;
  general: GeneralConfig;
  proxies: ProxyNode[];
  proxyGroups: ProxyGroup[];
  rules: SurgeRule[];
  hosts: Array<{ pattern: string; value: string; lineNumber: number; source: string }>;
  urlRewrites: Array<{ pattern: string; replacement: string; mode: string; lineNumber: number; source: string }>;
  mitm: { skipServerCertVerify: boolean; tcpConnection: boolean; hostnames: string[] };
  scripts: Array<{
    name: string;
    scriptType: string;
    pattern: string | null;
    scriptPath: string;
    requiresBody: boolean;
    lineNumber: number;
    source: string;
  }>;
  appliedModules: SgModuleMeta[];
  diagnostics: ParseDiagnostic[];
}

export interface ProfileSummary {
  name: string;
  rawContent: string;
  parsed: SurgeConfig;
  compiledSingboxJson: string;
  compilerWarnings: string[];
}

export interface RuleEvalInput {
  urlOrHost: string;
  resolvedIp?: string | null;
  destPort?: number | null;
  protocol?: string | null;
  processName?: string | null;
  processPath?: string | null;
  srcIp?: string | null;
}

export interface RuleTraceResult {
  normalizedDomain: string | null;
  normalizedIp: string | null;
  destPort: number;
  protocol: string;
  matchedRule: SurgeRule | null;
  policyChain: string[];
  finalLeafPolicy: string;
  evaluatedCount: number;
  elapsedMicros: number;
  notes: string[];
}
