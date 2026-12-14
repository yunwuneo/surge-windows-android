import type {
  ExternalResourceRefreshResult,
  ExternalResourcesSnapshot,
  MitmRuntimeStatus,
  RuntimeStatus,
  ScriptNotificationRecord,
  TelemetrySnapshot,
} from "./surge";

export type PlatformKind = "linux-server" | "windows" | "android";

export interface PlatformFeatureFlags {
  systemProxy: boolean;
  localTun: boolean;
  lanExplicitProxy: boolean;
  lanGateway: boolean;
  mitm: boolean;
  mitmCaSystemTrust: boolean;
  quickjsScripts: boolean;
  kernelAutoInstall: boolean;
  appSelfUpdate: boolean;
  openDataDir: boolean;
  relaunchAsAdmin: boolean;
  demoMode: boolean;
}

export interface PlatformCapabilities {
  platform: PlatformKind;
  version: string;
  features: PlatformFeatureFlags;
  gatewayHostReady: boolean;
  localTunCapable: boolean;
  hostname?: string | null;
}

/** Alias matching UI/UX spec terminology. */
export type RuntimeCapabilities = PlatformCapabilities;

// --- Authentication & Session ---

export interface AuthStatus {
  initialized: boolean;
  authenticated: boolean;
  version: string;
  tlsFingerprint?: string | null;
  tlsSelfSigned?: boolean;
  hostname?: string | null;
}

export interface AuthSetupRequest {
  bootstrapToken: string;
  password: string;
}

export interface AuthLoginRequest {
  password: string;
}

export interface ChangePasswordRequest {
  currentPassword: string;
  newPassword: string;
}

export interface ChangePasswordResponse {
  ok: boolean;
  requiresReauth?: boolean;
}

export interface SessionInfo {
  authenticated: boolean;
  csrfToken: string;
  expiresAt: string;
  idleExpiresAt: string;
}

export interface AuthRateLimitError {
  code: "rate_limited";
  message: string;
  retryAfterSecs: number;
  remainingAttempts?: number | null;
}

// --- Layered Health & LAN Bypass Gateway (mirrors crates/surge-server/src/ipc.rs) ---

export type DataPlaneState = "stopped" | "starting" | "running" | "degraded" | "error";

export type Ipv4GatewayState = "disabled" | "fail_closed" | "proxy_active" | "direct_fallback";

export type GatewayPhase =
  | "disabled"
  | "initializing_fail_closed"
  | "proxy_active"
  | "degraded_fail_closed"
  | "direct_fallback"
  | "stopped_fail_closed";

export type Ipv6CoverageState = "bypass_detected" | "unverified" | "ipv4_only_confirmed";

export type TakeoverStatus = "disabled" | "partial_takeover" | "ipv4_only_protected";

export type FailurePolicy = "fail_closed" | "fail_open_direct";

export type FallbackActionKind = "activate_direct" | "restore_fail_closed";

export interface ExplicitProxyConfig {
  lanEnabled: boolean;
  listenInterface: string | null;
  listenIp: string | null;
  httpPort: number;
  socksPort: number | null;
  allowedCidrs: string[];
}

export interface GatewayConfig {
  enabled: boolean;
  lanInterface: string;
  gatewayIp: string | null;
  upstreamRouterIp: string | null;
  managedClients: string[];
  bypassDestinations: string[];
  dnsAllowedCidrs: string[];
  dnsInternalPort: number;
  failurePolicy: FailurePolicy;
  fallbackDns: string | null;
  dnsProbeDomain: string | null;
  watchdogIntervalMs: number;
  watchdogFailureThreshold: number;
  watchdogRecoveryThreshold: number;
  webuiPort: number;
  webuiAllowedCidrs: string[];
}

export interface PendingTrialState {
  trialId: string;
  startedAt: string;
  expiresAt: string;
  deadlineEpochMs: number;
  remainingSecs: number;
  totalSecs: number;
  summary: string;
}

export type TrialState = PendingTrialState;

export interface FallbackRecord {
  id: string;
  startedAt: string;
  endedAt: string | null;
  reason: string;
  fallbackDns: string | null;
  manualOverride: boolean;
}

export interface WatchdogSnapshot {
  lastCheckAt: string | null;
  processAlive: boolean;
  tunUp: boolean;
  controllerOk: boolean;
  socksProbeOk: boolean;
  dnsUdpProbeOk: boolean;
  dnsTcpProbeOk: boolean;
  consecutiveFailures: number;
  consecutiveSuccesses: number;
  lastFailureReason: string | null;
}

export interface Ipv6BypassPeer {
  ipv4: string;
  mac: string;
  ipv6Addresses: string[];
}

export interface Ipv6CheckReport {
  coverage: Ipv6CoverageState;
  takeoverStatus: TakeoverStatus;
  hasLanDefaultRoute: boolean;
  lanGlobalAddresses: string[];
  bypassPeers: Ipv6BypassPeer[];
  confirmedIpv4Only: boolean;
  checkedAt: string | null;
}

export interface GatewayStatus {
  dataPlaneState: DataPlaneState;
  ipv4GatewayState: Ipv4GatewayState;
  phase: GatewayPhase;
  ipv6Coverage: Ipv6CoverageState;
  takeoverStatus: TakeoverStatus;
  localTunEnabled: boolean;
  gatewayHostReady: boolean;
  localTunCapable: boolean;
  kernelVersion: string;
  kernelVerified: boolean;
  kernelPid: number | null;
  internalFetchPort: number | null;
  activeEpoch: number;
  lastError: string | null;
  pendingTrial: PendingTrialState | null;
  activeFallback: FallbackRecord | null;
  fallbackHistory: FallbackRecord[];
  watchdog: WatchdogSnapshot;
  ipv6Report: Ipv6CheckReport;
  config: GatewayConfig;
  explicitProxy: ExplicitProxyConfig;
  networkRevision: number;
}

export interface GatewayOverviewResponse {
  config: GatewayConfig;
  explicitProxy: ExplicitProxyConfig;
  status: GatewayStatus;
  ipv6Coverage: Ipv6CoverageState;
  takeoverStatus: TakeoverStatus;
  pendingTrial: PendingTrialState | null;
  fallbackHistory: FallbackRecord[];
  networkRevision: number;
}

export type PreflightCheckStatus = "pass" | "warn" | "fail";

export interface PreflightCheckItem {
  id: string;
  label: string;
  status: PreflightCheckStatus;
  detail: string;
  remediation?: string | null;
}

export interface PreflightReport {
  ok: boolean;
  checks: PreflightCheckItem[];
  warnings: string[];
  errors: string[];
}

export interface NetworkTrialCandidate {
  gateway?: GatewayConfig | null;
  explicitProxy?: ExplicitProxyConfig | null;
  localTunEnabled?: boolean | null;
  webuiAllowedCidrs?: string[] | null;
  summary?: string | null;
}

export interface GatewayConfigUpdateRequest {
  candidate: GatewayConfig;
  trialSeconds?: number;
  expectedRevision: number;
}

export interface GatewayConfigUpdateResponse {
  trialId: string;
  expiresAt: string;
  trial: PendingTrialState;
  status: GatewayStatus;
}

export interface TrialConfirmResponse {
  confirmed: boolean;
  networkRevision: number;
  status: GatewayStatus;
}

export interface TrialRollbackResponse {
  rolledBack: boolean;
  status: GatewayStatus;
}

export interface FallbackOverrideRequest {
  action: FallbackActionKind;
  fallbackDns?: string | null;
}

export interface ExplicitProxyUpdateRequest {
  lanEnabled: boolean;
  listenInterface: string | null;
  listenIp?: string | null;
  httpPort: number;
  socksPort: number | null;
  allowedCidrs: string[];
  expectedRevision: number;
  trialSeconds?: number;
}

// --- System Info, Diagnostics, TLS, Preferences & Backup ---

export interface SystemInfo {
  appVersion: string;
  arch: string;
  hostname?: string | null;
  kernelVersion: string;
  kernelVerified: boolean;
  geoipSrsInstalled?: boolean;
  upgradeGuide: string[];
}

export interface NetworkInterfaceInfo {
  name: string;
  isUp: boolean;
  mac: string | null;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  defaultGatewayIpv4: string | null;
  isAllowedGatewayIface: boolean;
}

export interface Port53CheckReport {
  conflict: boolean;
  loopbackResolverDetected: boolean;
  listeners: string[];
  internalPortFree: boolean;
  detail: string;
}

export interface SysctlStatusReport {
  ipForward: number | null;
  allSendRedirects: number | null;
  lanSendRedirects: number | null;
  allAcceptRedirects: number | null;
  lanAcceptRedirects: number | null;
  allRpFilter: number | null;
  lanRpFilter: number | null;
  tunRpFilter: number | null;
  ready: boolean;
}

export interface SystemDiagnostics {
  interfaces: NetworkInterfaceInfo[];
  port53Check: Port53CheckReport;
  sysctlStatus: SysctlStatusReport;
  firewallWarnings: string[];
  ipv6Check: Ipv6CheckReport;
  watchdogHistory: WatchdogSnapshot[];
  recoveryGuide: string[];
}

export interface TlsCertInfo {
  selfSigned: boolean;
  subject: string;
  sans: string[];
  sha256Fingerprint: string;
  notBefore: string;
  notAfter: string;
}

export interface TlsCertUploadRequest {
  certPem: string;
  keyPem: string;
}

export interface ServerPreferences {
  sessionIdleMinutes: number;
  allowedHosts: string[];
  webuiAllowedCidrs: string[];
  serverPrefsRevision: number;
  telemetryEnabled: boolean;
}

export interface ServerPreferencesUpdateRequest {
  sessionIdleMinutes?: number;
  allowedHosts?: string[];
  webuiAllowedCidrs?: string[];
  telemetryEnabled?: boolean;
  expectedRevision: number;
  trialSeconds?: number;
}

export interface ServerPreferencesUpdateResponse extends ServerPreferences {
  pendingTrial?: PendingTrialState | null;
}

export interface SystemRestoreResult {
  restoredProfiles: string[];
  restoredModulesCount: number;
  gatewayConfigRestored: boolean;
  manualReconfigureItems: string[];
  profileRevision: number;
  networkRevision: number;
}

// --- Optimistic Concurrency (409) & Dry-Run Profile Validation ---

export interface RevisionConflictError {
  code: "revision_conflict";
  message: string;
  currentRevision: number;
  expectedRevision: number;
  updatedAt?: string | null;
}

export interface ServerApiError {
  code: string;
  message: string;
  retryAfterSecs?: number;
  currentRevision?: number;
  expectedRevision?: number;
}

export interface ProfileCompatibilityIssue {
  lineNumber: number;
  section: string;
  source: string;
  severity: "warning" | "error";
  kind: "skipped" | "degraded" | "parsed-only" | "unsupported";
  message: string;
}

export interface ValidateProfileResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  compatibilityIssues: ProfileCompatibilityIssue[];
}

export interface ProfileListResponse {
  active: string;
  profiles: string[];
  profileRevision: number;
}

// --- Server-Sent Events (/api/v1/events) ---

export type ServerSseEvent =
  | { event: "runtimeStatus"; id?: string; data: RuntimeStatus }
  | { event: "telemetry"; id?: string; data: TelemetrySnapshot }
  | { event: "gatewayStatus"; id?: string; data: GatewayStatus }
  | { event: "trialState"; id?: string; data: { trial: PendingTrialState | null } }
  | {
      event: "profileRevisionChanged";
      id?: string;
      data: { profileRevision: number; activeProfileName: string; reason: string };
    }
  | {
      event: "externalResourcesUpdated";
      id?: string;
      data: { snapshot: ExternalResourcesSnapshot; result: ExternalResourceRefreshResult | null };
    }
  | { event: "mitmStatusChanged"; id?: string; data: { mitm: MitmRuntimeStatus } }
  | { event: "scriptLogsUpdated"; id?: string; data: { revision: number; errorCount: number } }
  | {
      event: "scriptNotification";
      id?: string;
      data: { scriptName: string; timestamp: string } & ScriptNotificationRecord;
    }
  | {
      event: "snapshotRequired";
      id?: string;
      data: { reason: string; lastEventId?: string | null };
    };
