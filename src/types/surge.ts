import type {
  DataPlaneState,
  Ipv4GatewayState,
  Ipv6CoverageState,
  PendingTrialState,
  ProfileCompatibilityIssue,
  TakeoverStatus,
} from "./server";

export type OutboundMode = "rule" | "global" | "direct";
export type RequestStatus = "active" | "completed" | "rejected";
export type NavTab = "overview" | "requests" | "policies" | "rules" | "mitm" | "profiles" | "settings";

export interface DesktopPreferences {
  closeToTray: boolean;
  startMinimized: boolean;
  autoStartEngine: boolean;
  launchAtLogin: boolean;
  autoCheckUpdates: boolean;
  autoEnableSystemProxy: boolean;
  autoSyncOnStartup: boolean;
  telemetryEnabled: boolean;
}

export interface AppliedModuleRecord {
  id: string;
  name: string;
  desc: string;
  category: string | null;
  enabled: boolean;
  args: Record<string, string>;
  defaultArguments: Record<string, string>;
  argumentsDesc: string | null;
  installedAt: string;
  source: string;
}

export type UpdatePackageKind = "exe" | "msi";

export interface InstallUpdateError {
  message: string;
  installerInvalid?: boolean;
}

export interface AppUpdateCheckResult {
  currentVersion: string;
  latestVersion: string | null;
  channel: "beta";
  updateAvailable: boolean;
  critical: boolean;
  changelog: string | null;
  tokenConfigured: boolean;
  portalUrl: string;
}

export interface AppUpdateDownloadProgress {
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
}

export interface DownloadedUpdateInfo {
  filePath: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  md5: string;
  verifiedIntegrity: boolean;
  packageKind: UpdatePackageKind;
}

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

export type CaTrustStatus = "missing" | "untrusted" | "trusted" | "expired" | "manual-required";

export interface MitmCaInfo {
  exists: boolean;
  commonName: string | null;
  sha256Fingerprint: string | null;
  notBefore: string | null;
  notAfter: string | null;
  remainingDays: number | null;
  keyAlgorithm: string;
  certPemPath: string;
  trustStatus: CaTrustStatus;
  trustStoreLocation: string | null;
}

export interface MitmRuntimeStatus {
  enabled: boolean;
  active: boolean;
  listenPort: number | null;
  reinjectPort: number | null;
  ca: MitmCaInfo;
}

export interface CaExportPayload {
  path: string;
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
  profileRevision: number;
  externalResourcesRevision: number;
  mitm: MitmRuntimeStatus;
  httpCaptureEnabled?: boolean;
  dataPlaneState?: DataPlaneState;
  ipv4GatewayState?: Ipv4GatewayState;
  ipv6Coverage?: Ipv6CoverageState;
  takeoverStatus?: TakeoverStatus;
  networkRevision?: number;
  pendingTrial?: PendingTrialState | null;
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
  packageName?: string | null;
  sourceIp?: string | null;
  sourcePort?: number | null;
  inboundType?: string | null;
  dnsMode?: string | null;
  kernelRule?: string | null;
  kernelRulePayload?: string | null;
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
  http?: HttpInspectionInfo;
}

export type HttpHeaderPhase = "request" | "response";
export type HttpPipelineStepKind = "url-rewrite" | "header-rewrite" | "map-local" | "script";
export type HttpPipelineStepOutcome = "applied" | "matched-noop" | "timeout" | "error";

export interface HttpPipelineStep {
  kind: HttpPipelineStepKind;
  phase: string;
  name: string;
  lineNumber: number;
  source: string;
  outcome: HttpPipelineStepOutcome;
  durationMs: number;
  summary: string;
  scriptLogId: string | null;
}

export interface HttpHeaderSummary {
  index: number;
  name: string;
  value: string;
  sensitive: boolean;
  valueLength: number;
  modifiedBy: HttpPipelineStepKind | null;
}

export interface RawHeaderEntry {
  name: string;
  value: string;
}

export interface HttpInspectionInfo {
  mitmDecrypted: boolean;
  protocolVersion: string;
  method: string;
  sanitizedUrl: string;
  sanitizedPath: string;
  rewrittenUrl: string | null;
  statusCode: number | null;
  statusText: string | null;
  contentType: string | null;
  requestHeaders: HttpHeaderSummary[];
  responseHeaders: HttpHeaderSummary[];
  pipeline: HttpPipelineStep[];
  hasRewrite: boolean;
  hasMapLocal: boolean;
  hasScript: boolean;
  scriptFailed: boolean;
  requestContentType?: string | null;
  requestContentEncoding?: string | null;
  responseContentEncoding?: string | null;
  requestBodySize?: number | null;
  responseBodySize?: number | null;
  hasCapturedRequestBody?: boolean;
  hasCapturedResponseBody?: boolean;
  timingTtfbMs?: number | null;
}

export interface CapturedBodyPayload {
  requestId: string;
  phase: HttpHeaderPhase;
  contentType: string | null;
  contentEncoding: string | null;
  totalBytes: number;
  capturedBytes: number;
  truncated: boolean;
  isBinary: boolean;
  textPreview: string | null;
  bytesBase64: string;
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
  includeAllProxies: boolean;
  updateIntervalSecs: number | null;
  hidden: boolean;
  noAlert: boolean;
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
  updateIntervalSecs: number | null;
}

export interface SgModuleMeta {
  name: string;
  desc: string;
  category: string | null;
  defaultArguments: Record<string, string>;
  argumentsDesc: string | null;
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
  extra?: Record<string, string>;
}

export interface UrlRewriteEntry {
  pattern: string;
  replacement: string;
  mode: string;
  lineNumber: number;
  source: string;
}

export interface HeaderRewriteEntry {
  scope: "http-request" | "http-response";
  pattern: string;
  action: "header-add" | "header-del" | "header-replace" | "header-replace-regex";
  headerName: string;
  valueRegex: string | null;
  value: string | null;
  lineNumber: number;
  source: string;
}

export interface MapLocalEntry {
  pattern: string;
  dataType: "text" | "base64" | "tiny-gif" | "file";
  data: string;
  statusCode: number;
  headers: [string, string][];
  lineNumber: number;
  source: string;
}

export interface MitmConfig {
  enable: boolean;
  skipServerCertVerify: boolean;
  tcpConnection: boolean;
  h2: boolean;
  hasCaP12: boolean;
  hasCaPassphrase: boolean;
  hostnames: string[];
}

// Unsupported ScriptKind values serialize as their original strings.
export interface ScriptEntry {
  name: string;
  scriptType: string;
  pattern: string | null;
  scriptPath: string;
  requiresBody: boolean;
  lineNumber: number;
  source: string;
  kind: string;
  maxSize: number | null;
  timeoutSecs: number | null;
  argument: string | null;
  debug: boolean;
  binaryBodyMode: boolean;
  scriptUpdateIntervalSecs: number | null;
  enabled: boolean;
}

export type ScriptHookKind = "http-request" | "http-response" | "cron" | "event" | "generic";
export type ScriptRunOutcome = "ok" | "timeout" | "error";

export interface ScriptNotificationRecord {
  title: string;
  subtitle: string | null;
  body: string;
}

export interface ScriptLogEntry {
  id: string;
  timestamp: string;
  scriptName: string;
  hook: ScriptHookKind;
  outcome: ScriptRunOutcome;
  durationMs: number;
  requestId: string | null;
  sanitizedUrl: string | null;
  modified: boolean;
  modificationSummary: string | null;
  consoleLines: string[];
  notifications: ScriptNotificationRecord[];
  errorMessage: string | null;
}

export interface ScriptLogsSnapshot {
  revision: number;
  entries: ScriptLogEntry[];
  errorCount: number;
}

export interface PersistentStoreEntrySummary {
  key: string;
  valuePreview: string;
  valueBytes: number;
}

export interface SurgeConfig {
  managed: { url: string; intervalSecs: number | null; strict: boolean } | null;
  general: GeneralConfig;
  proxies: ProxyNode[];
  proxyGroups: ProxyGroup[];
  rules: SurgeRule[];
  hosts: Array<{ pattern: string; value: string; lineNumber: number; source: string }>;
  urlRewrites: UrlRewriteEntry[];
  headerRewrites: HeaderRewriteEntry[];
  mapLocals: MapLocalEntry[];
  mitm: MitmConfig;
  scripts: ScriptEntry[];
  appliedModules: SgModuleMeta[];
  diagnostics: ParseDiagnostic[];
}

export interface ProfileSummary {
  name: string;
  rawContent: string;
  parsed: SurgeConfig;
  compiledSingboxJson: string;
  compilerWarnings: string[];
  profileRevision: number;
  compatibilityIssues?: ProfileCompatibilityIssue[];
}

export type ExternalResourceKind = "rule-set" | "domain-set" | "policy-path" | "script";

export type ExternalResourceSyncStatus =
  | "uncached"
  | "syncing"
  | "updated"
  | "not-modified"
  | "cached"
  | "stale-fallback"
  | "error";

export type ExternalResourceRefreshTrigger = "manual-all" | "manual-kind" | "manual-single" | "background" | "startup";

export interface RuleSetEntryBreakdown {
  domains: number;
  domainSuffixes: number;
  domainKeywords: number;
  ipCidrs: number;
  processNames: number;
  packageNames?: number;
}

export interface ExternalResourceItem {
  id: string;
  kind: ExternalResourceKind;
  displayLabel: string;
  host: string;
  associatedGroups: string[];
  associatedPolicies: string[];
  referenceCount: number;
  referenceLines: number[];
  entryCount: number | null;
  entryBreakdown: RuleSetEntryBreakdown | null;
  updateIntervalSecs: number;
  status: ExternalResourceSyncStatus;
  httpStatus: number | null;
  hasEtag: boolean;
  etagHint: string | null;
  hasValidCache: boolean;
  lastCheckedAt: string | null;
  lastUpdatedAt: string | null;
  nextCheckAt: string | null;
  lastError: string | null;
}

export interface ExternalResourcesSummary {
  total: number;
  policyPathCount: number;
  rulesetCount: number;
  scriptCount: number;
  updatedCount: number;
  notModifiedCount: number;
  fallbackCount: number;
  errorCount: number;
  uncachedCount: number;
  syncingCount: number;
  lastSyncAt: string | null;
}

export interface ExternalResourcesSnapshot {
  revision: number;
  syncing: boolean;
  items: ExternalResourceItem[];
  summary: ExternalResourcesSummary;
}

export interface ExternalResourceRefreshResult {
  trigger: ExternalResourceRefreshTrigger;
  profileRevision: number;
  checkedCount: number;
  updatedCount: number;
  notModifiedCount: number;
  fallbackCount: number;
  errorCount: number;
  reloaded: boolean;
  reloadError: string | null;
  snapshot: ExternalResourcesSnapshot;
}

export type RuntimeEvent =
  | { type: "profileRevisionChanged"; profileRevision: number; activeProfileName: string; reason: string }
  | { type: "externalResourcesUpdated"; snapshot: ExternalResourcesSnapshot; result: ExternalResourceRefreshResult | null }
  | { type: "mitmStatusChanged"; mitm: MitmRuntimeStatus }
  | { type: "scriptLogsUpdated"; revision: number; errorCount: number }
  | ({ type: "scriptNotification"; scriptName: string; timestamp: string } & ScriptNotificationRecord);

export interface RuleEvalInput {
  urlOrHost: string;
  resolvedIp?: string | null;
  destPort?: number | null;
  protocol?: string | null;
  processName?: string | null;
  processPath?: string | null;
  packageName?: string | null;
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
