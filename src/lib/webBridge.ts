/// <reference types="vite/client" />
import type {
  AuthLoginRequest,
  AuthRateLimitError,
  AuthSetupRequest,
  AuthStatus,
  ChangePasswordRequest,
  ChangePasswordResponse,
  ExplicitProxyUpdateRequest,
  FallbackOverrideRequest,
  GatewayConfig,
  GatewayConfigUpdateRequest,
  GatewayConfigUpdateResponse,
  GatewayOverviewResponse,
  GatewayStatus,
  PlatformCapabilities,
  PreflightReport,
  ProfileListResponse,
  RevisionConflictError,
  ServerApiError,
  ServerPreferences,
  ServerPreferencesUpdateRequest,
  ServerPreferencesUpdateResponse,
  ServerSseEvent,
  SessionInfo,
  SystemDiagnostics,
  SystemInfo,
  SystemRestoreResult,
  TlsCertInfo,
  TlsCertUploadRequest,
  TrialConfirmResponse,
  TrialRollbackResponse,
  ValidateProfileResult,
} from "../types/server";
import type {
  AppliedModuleRecord,
  CapturedBodyPayload,
  ExternalResourceKind,
  ExternalResourceRefreshResult,
  ExternalResourcesSnapshot,
  HttpHeaderPhase,
  MitmCaInfo,
  OutboundMode,
  PersistentStoreEntrySummary,
  ProfileSummary,
  RawHeaderEntry,
  RuleEvalInput,
  RuleTraceResult,
  RuntimeStatus,
  ScriptLogsSnapshot,
  TelemetrySnapshot,
} from "../types/surge";

export type ConflictResourceKind = "profile" | "network" | "serverPrefs";

export class WebApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSecs?: number;
  readonly currentRevision?: number;
  readonly expectedRevision?: number;
  readonly raw?: unknown;

  constructor(
    message: string,
    status: number,
    code = "api_error",
    extra?: {
      retryAfterSecs?: number;
      currentRevision?: number;
      expectedRevision?: number;
      raw?: unknown;
    }
  ) {
    super(message);
    this.name = "WebApiError";
    this.status = status;
    this.code = code;
    this.retryAfterSecs = extra?.retryAfterSecs;
    this.currentRevision = extra?.currentRevision;
    this.expectedRevision = extra?.expectedRevision;
    this.raw = extra?.raw;
  }
}

export class RevisionConflictApiError extends WebApiError {
  readonly currentRevision: number;
  readonly expectedRevision: number;
  readonly updatedAt: string | null;
  readonly resource: ConflictResourceKind;

  constructor(
    resource: ConflictResourceKind,
    payload: Partial<RevisionConflictError>,
    fallbackExpected: number
  ) {
    const currentRevision = typeof payload.currentRevision === "number" ? payload.currentRevision : fallbackExpected + 1;
    const expectedRevision = typeof payload.expectedRevision === "number" ? payload.expectedRevision : fallbackExpected;
    super(
      payload.message || `配置版本冲突：本地基于版本 #${expectedRevision}，服务端已更新至版本 #${currentRevision}`,
      409,
      "revision_conflict",
      { currentRevision, expectedRevision, raw: payload }
    );
    this.name = "RevisionConflictApiError";
    this.resource = resource;
    this.currentRevision = currentRevision;
    this.expectedRevision = expectedRevision;
    this.updatedAt = payload.updatedAt ?? null;
  }
}

export class RateLimitApiError extends WebApiError {
  readonly retryAfterSecs: number;
  readonly remainingAttempts: number | null;

  constructor(message: string, retryAfterSecs: number, remainingAttempts: number | null = null, raw?: unknown) {
    super(message, 429, "rate_limited", { retryAfterSecs, raw });
    this.name = "RateLimitApiError";
    this.retryAfterSecs = Math.max(1, Math.ceil(retryAfterSecs));
    this.remainingAttempts = remainingAttempts;
  }
}

export class UnauthorizedApiError extends WebApiError {
  readonly remainingAttempts: number | null;

  constructor(
    message = "登录会话已过期，请重新登录",
    remainingAttempts: number | null = null,
    code = "unauthorized"
  ) {
    super(message, 401, code);
    this.name = "UnauthorizedApiError";
    this.remainingAttempts = remainingAttempts;
  }
}

export class NetworkUnavailableApiError extends Error {
  constructor(message = "无法连接到服务器，请检查网络连接或服务状态") {
    super(message);
    this.name = "NetworkUnavailableApiError";
  }
}

export function isRevisionConflictError(error: unknown): error is RevisionConflictApiError {
  return error instanceof RevisionConflictApiError;
}

export function isRateLimitError(error: unknown): error is RateLimitApiError {
  return error instanceof RateLimitApiError;
}

export function isUnauthorizedError(error: unknown): error is UnauthorizedApiError {
  return error instanceof UnauthorizedApiError;
}

/** Explicit opt-in dev mock mode ONLY when running `vite dev` with `?mock=1`. Never enabled in production builds. */
export function isDevMockEnabled(): boolean {
  return Boolean(
    import.meta.env.DEV &&
      typeof window !== "undefined" &&
      new URLSearchParams(window.location.search).get("mock") === "1"
  );
}

export type SseConnectionPhase = "idle" | "connecting" | "connected" | "reconnecting" | "disconnected";

export interface SseConnectionState {
  phase: SseConnectionPhase;
  stale: boolean;
  lastSyncAt: number | null;
  nextRetryAt: number | null;
  attempt: number;
}

const SSE_EVENT_NAMES: Array<ServerSseEvent["event"]> = [
  "runtimeStatus",
  "telemetry",
  "gatewayStatus",
  "trialState",
  "profileRevisionChanged",
  "externalResourcesUpdated",
  "mitmStatusChanged",
  "scriptLogsUpdated",
  "scriptNotification",
  "snapshotRequired",
];

let csrfToken: string | null = null;
let latestProfileRevision = 0;
let latestNetworkRevision = 0;
let latestServerPrefsRevision = 0;
let lastSuccessfulSyncAt: number | null = null;

const unauthorizedListeners = new Set<() => void>();
const syncListeners = new Set<(timestampMs: number) => void>();

function markSynced(ts = Date.now()) {
  lastSuccessfulSyncAt = ts;
  syncListeners.forEach((fn) => fn(ts));
}

function notifyUnauthorized() {
  csrfToken = null;
  unauthorizedListeners.forEach((fn) => fn());
}

function parseRetryAfter(response: Response, payload: Partial<AuthRateLimitError & ServerApiError> | null): number {
  if (typeof payload?.retryAfterSecs === "number" && Number.isFinite(payload.retryAfterSecs) && payload.retryAfterSecs > 0) {
    return payload.retryAfterSecs;
  }
  const header = response.headers.get("Retry-After");
  if (header) {
    const secs = Number(header);
    if (Number.isFinite(secs) && secs > 0) return secs;
    const dateMs = Date.parse(header);
    if (Number.isFinite(dateMs)) {
      const diff = Math.ceil((dateMs - Date.now()) / 1000);
      if (diff > 0) return diff;
    }
  }
  return 15;
}

async function parseErrorBody(response: Response): Promise<Record<string, unknown> | null> {
  const contentType = response.headers.get("Content-Type") ?? "";
  try {
    if (contentType.includes("application/json")) {
      const parsed: unknown = await response.json();
      if (parsed && typeof parsed === "object") return parsed as Record<string, unknown>;
    } else {
      const text = (await response.text()).trim();
      if (text) {
        try {
          const parsed: unknown = JSON.parse(text);
          if (parsed && typeof parsed === "object") return parsed as Record<string, unknown>;
        } catch {
          return { message: text };
        }
      }
    }
  } catch {
    // Ignore unreadable error payloads.
  }
  return null;
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  skipAuthNotify?: boolean;
  skipCsrf?: boolean;
  conflictResource?: ConflictResourceKind;
  expectedRevision?: number;
  allow404Null?: boolean;
  timeoutMs?: number;
}

async function fetchJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const isWrite = method !== "GET";

  if (isWrite && !options.skipCsrf && !csrfToken) {
    try {
      const session = await webBridge.getSession();
      csrfToken = session.csrfToken;
    } catch (error) {
      if (error instanceof UnauthorizedApiError) throw error;
    }
  }

  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  let bodyStr: string | undefined;
  if (isWrite) {
    headers["Content-Type"] = "application/json";
    if (!options.skipCsrf && csrfToken) {
      headers["X-Surge-Csrf"] = csrfToken;
    }
    if (options.body !== undefined) {
      bodyStr = JSON.stringify(options.body);
    }
  }

  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), options.timeoutMs ?? 30_000);

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: bodyStr,
      cache: "no-store",
      signal: controller.signal,
    });
  } catch (error) {
    window.clearTimeout(timeout);
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new NetworkUnavailableApiError("请求超时，服务器暂无响应");
    }
    throw new NetworkUnavailableApiError();
  } finally {
    window.clearTimeout(timeout);
  }

  if (options.allow404Null && response.status === 404) {
    return null as T;
  }

  if (!response.ok) {
    const payload = await parseErrorBody(response);
    const message =
      (typeof payload?.message === "string" && payload.message) ||
      (typeof payload?.error === "string" && payload.error) ||
      `请求失败 (HTTP ${response.status})`;
    const code = typeof payload?.code === "string" ? payload.code : `http_${response.status}`;

    if (response.status === 401) {
      if (!options.skipAuthNotify && code !== "invalid_credentials") {
        notifyUnauthorized();
      }
      const remaining =
        typeof payload?.remainingAttempts === "number" ? payload.remainingAttempts : null;
      throw new UnauthorizedApiError(message, remaining, code);
    }
    if (response.status === 429) {
      const retryAfter = parseRetryAfter(response, payload as Partial<AuthRateLimitError> | null);
      const remaining =
        typeof payload?.remainingAttempts === "number" ? payload.remainingAttempts : null;
      throw new RateLimitApiError(message, retryAfter, remaining, payload);
    }
    if (
      response.status === 409 &&
      (code === "revision_conflict" || typeof payload?.currentRevision === "number")
    ) {
      const conflict = new RevisionConflictApiError(
        options.conflictResource ?? "profile",
        payload as Partial<RevisionConflictError>,
        options.expectedRevision ?? 0
      );
      if (conflict.resource === "profile") latestProfileRevision = Math.max(latestProfileRevision, conflict.currentRevision);
      if (conflict.resource === "network") latestNetworkRevision = Math.max(latestNetworkRevision, conflict.currentRevision);
      if (conflict.resource === "serverPrefs") latestServerPrefsRevision = Math.max(latestServerPrefsRevision, conflict.currentRevision);
      throw conflict;
    }

    throw new WebApiError(message, response.status, code, {
      retryAfterSecs: typeof payload?.retryAfterSecs === "number" ? payload.retryAfterSecs : undefined,
      currentRevision: typeof payload?.currentRevision === "number" ? payload.currentRevision : undefined,
      expectedRevision: typeof payload?.expectedRevision === "number" ? payload.expectedRevision : undefined,
      raw: payload,
    });
  }

  markSynced();

  if (response.status === 204) {
    return undefined as T;
  }
  const text = await response.text();
  if (!text.trim()) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

async function downloadBinaryFile(path: string, fallbackFilename: string): Promise<string> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new NetworkUnavailableApiError();
  }

  if (!response.ok) {
    const payload = await parseErrorBody(response);
    const message =
      (typeof payload?.message === "string" && payload.message) ||
      `下载失败 (HTTP ${response.status})`;
    if (response.status === 401) {
      notifyUnauthorized();
      throw new UnauthorizedApiError(message);
    }
    throw new WebApiError(message, response.status);
  }

  const disposition = response.headers.get("Content-Disposition") ?? "";
  const matchedName =
    /filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1] ??
    /filename="?([^";]+)"?/i.exec(disposition)?.[1];
  const filename = matchedName ? decodeURIComponent(matchedName.trim()) : fallbackFilename;

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  try {
    anchor.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  return filename;
}

export interface SseSubscriptionOptions {
  onEvent: (event: ServerSseEvent) => void;
  onStateChange: (state: SseConnectionState) => void;
  onSnapshotRequired: (reason: string) => void | Promise<void>;
}

export interface SseSubscriptionHandle {
  close: () => void;
  reconnectNow: () => void;
}

export function subscribeServerSse(options: SseSubscriptionOptions): SseSubscriptionHandle {
  let disposed = false;
  let es: EventSource | null = null;
  let retryTimer: number | null = null;
  let graceTimer: number | null = null;
  let attempt = 0;
  let hasConnectedOnce = false;
  let reconciling = false;
  let reconcileSeq = 0;
  let state: SseConnectionState = {
    phase: "connecting",
    stale: false,
    lastSyncAt: lastSuccessfulSyncAt,
    nextRetryAt: null,
    attempt: 0,
  };

  const emitState = (patch: Partial<SseConnectionState>) => {
    state = { ...state, ...patch };
    options.onStateChange(state);
  };

  const clearRetryTimer = () => {
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
      retryTimer = null;
    }
  };

  const clearGraceTimer = () => {
    if (graceTimer !== null) {
      window.clearTimeout(graceTimer);
      graceTimer = null;
    }
  };

  const closeSource = () => {
    if (es) {
      es.close();
      es = null;
    }
  };

  const runReconcile = (source: EventSource, reason: string) => {
    reconciling = true;
    const seq = ++reconcileSeq;
    emitState({ phase: "reconnecting", stale: true, nextRetryAt: null, attempt: 0 });
    void Promise.resolve(options.onSnapshotRequired(reason)).finally(() => {
      if (disposed || es !== source || seq !== reconcileSeq) return;
      reconciling = false;
      const now = Date.now();
      markSynced(now);
      emitState({ phase: "connected", stale: false, lastSyncAt: now, nextRetryAt: null, attempt: 0 });
    });
  };

  const scheduleReconnect = () => {
    if (disposed) return;
    attempt += 1;
    const baseMs = Math.min(30_000, 1000 * Math.pow(2, Math.min(attempt - 1, 5)));
    const jitterMs = Math.floor(Math.random() * 400);
    const delayMs = baseMs + jitterMs;
    const nextRetryAt = Date.now() + delayMs;
    const phase: SseConnectionPhase = attempt >= 4 ? "disconnected" : "reconnecting";

    if (attempt === 1 && !state.stale) {
      emitState({ phase, nextRetryAt, attempt });
      if (graceTimer === null) {
        graceTimer = window.setTimeout(() => {
          graceTimer = null;
          if (!disposed && state.phase !== "connected") {
            emitState({ stale: true });
          }
        }, 3000);
      }
    } else {
      clearGraceTimer();
      emitState({ phase, stale: true, nextRetryAt, attempt });
    }

    clearRetryTimer();
    retryTimer = window.setTimeout(() => {
      retryTimer = null;
      if (!disposed) connect();
    }, delayMs);
  };

  const handleDisconnect = async () => {
    reconciling = false;
    reconcileSeq += 1;
    closeSource();
    if (disposed) return;
    // Check whether disconnect was caused by an expired session (401) before reconnecting.
    try {
      const session = await webBridge.getSession();
      if (disposed) return;
      csrfToken = session.csrfToken;
    } catch (error) {
      if (disposed) return;
      if (error instanceof UnauthorizedApiError) {
        clearGraceTimer();
        clearRetryTimer();
        emitState({ phase: "disconnected", stale: true, nextRetryAt: null });
        return;
      }
    }
    scheduleReconnect();
  };

  const connect = () => {
    if (disposed) return;
    // Do NOT clear graceTimer here: if the new EventSource hangs (TCP blackhole),
    // the 3s disconnect grace window must still expire and flip `stale: true`.
    clearRetryTimer();
    closeSource();
    emitState({ phase: attempt > 0 ? "reconnecting" : "connecting", nextRetryAt: null });

    // Strict security boundary: same-origin cookie auth ONLY, never pass secrets in URL query parameters.
    const source = new EventSource("/api/v1/events", { withCredentials: true });
    es = source;

    source.onopen = () => {
      if (disposed || es !== source) return;
      clearRetryTimer();
      clearGraceTimer();
      const wasStaleOrReconnect = hasConnectedOnce || attempt > 0 || state.stale;
      hasConnectedOnce = true;
      attempt = 0;
      if (wasStaleOrReconnect) {
        // Hold write-gating (`stale: true`) until full snapshot reconciliation finishes.
        runReconcile(source, "reconnected");
      } else {
        const now = Date.now();
        markSynced(now);
        emitState({ phase: "connected", stale: false, lastSyncAt: now, nextRetryAt: null, attempt: 0 });
      }
    };

    source.onerror = () => {
      if (disposed || es !== source) return;
      void handleDisconnect();
    };

    for (const eventName of SSE_EVENT_NAMES) {
      source.addEventListener(eventName, (rawEvent) => {
        if (disposed || es !== source) return;
        const msg = rawEvent as MessageEvent<string>;
        try {
          const data: unknown = JSON.parse(msg.data);
          const now = Date.now();
          markSynced(now);
          if (!reconciling && (state.stale || state.phase !== "connected")) {
            clearGraceTimer();
            emitState({ phase: "connected", stale: false, lastSyncAt: now, nextRetryAt: null, attempt: 0 });
          } else {
            state = { ...state, lastSyncAt: now };
          }

          if (eventName === "runtimeStatus" && data && typeof data === "object") {
            const st = data as RuntimeStatus;
            if (typeof st.profileRevision === "number") latestProfileRevision = Math.max(latestProfileRevision, st.profileRevision);
            if (typeof st.networkRevision === "number") latestNetworkRevision = Math.max(latestNetworkRevision, st.networkRevision);
          } else if (eventName === "gatewayStatus" && data && typeof data === "object") {
            const gw = data as GatewayStatus;
            if (typeof gw.networkRevision === "number") latestNetworkRevision = Math.max(latestNetworkRevision, gw.networkRevision);
          } else if (eventName === "profileRevisionChanged" && data && typeof data === "object") {
            const rev = (data as { profileRevision?: number }).profileRevision;
            if (typeof rev === "number") latestProfileRevision = Math.max(latestProfileRevision, rev);
          }

          const typedEvent = {
            event: eventName,
            id: msg.lastEventId || undefined,
            data,
          } as ServerSseEvent;
          options.onEvent(typedEvent);

          if (eventName === "snapshotRequired") {
            const reason = (data as { reason?: string })?.reason ?? "snapshot-required";
            runReconcile(source, reason);
          }
        } catch {
          // Ignore malformed SSE frames.
        }
      });
    }
  };

  connect();

  return {
    close() {
      disposed = true;
      reconciling = false;
      reconcileSeq += 1;
      clearRetryTimer();
      clearGraceTimer();
      closeSource();
    },
    reconnectNow() {
      if (disposed) return;
      attempt = 0;
      connect();
    },
  };
}

export const webBridge = {
  // --- Revision & Session State Helpers ---
  getCsrfToken: () => csrfToken,
  setCsrfToken: (token: string | null) => {
    csrfToken = token;
  },
  getLastSyncAt: () => lastSuccessfulSyncAt,
  getProfileRevision: () => latestProfileRevision,
  setProfileRevision: (rev: number) => {
    if (Number.isFinite(rev) && rev >= 0) latestProfileRevision = rev;
  },
  getNetworkRevision: () => latestNetworkRevision,
  setNetworkRevision: (rev: number) => {
    if (Number.isFinite(rev) && rev >= 0) latestNetworkRevision = rev;
  },
  getServerPrefsRevision: () => latestServerPrefsRevision,
  setServerPrefsRevision: (rev: number) => {
    if (Number.isFinite(rev) && rev >= 0) latestServerPrefsRevision = rev;
  },
  onUnauthorized(listener: () => void): () => void {
    unauthorizedListeners.add(listener);
    return () => unauthorizedListeners.delete(listener);
  },
  onSync(listener: (timestampMs: number) => void): () => void {
    syncListeners.add(listener);
    return () => syncListeners.delete(listener);
  },

  // --- Auth ---
  async getAuthStatus(): Promise<AuthStatus> {
    return fetchJson<AuthStatus>("/api/v1/auth/status", { skipAuthNotify: true });
  },

  async setupAuth(req: AuthSetupRequest): Promise<SessionInfo> {
    const info = await fetchJson<SessionInfo>("/api/v1/auth/setup", {
      method: "POST",
      body: req,
      skipAuthNotify: true,
      skipCsrf: true,
    });
    csrfToken = info.csrfToken;
    return info;
  },

  async login(req: AuthLoginRequest): Promise<SessionInfo> {
    const info = await fetchJson<SessionInfo>("/api/v1/auth/login", {
      method: "POST",
      body: req,
      skipAuthNotify: true,
      skipCsrf: true,
    });
    csrfToken = info.csrfToken;
    return info;
  },

  async getSession(): Promise<SessionInfo> {
    const info = await fetchJson<SessionInfo>("/api/v1/auth/session");
    csrfToken = info.csrfToken;
    return info;
  },

  async logout(): Promise<void> {
    try {
      await fetchJson<void>("/api/v1/auth/logout", { method: "POST" });
    } finally {
      csrfToken = null;
    }
  },

  async logoutAll(): Promise<void> {
    try {
      await fetchJson<void>("/api/v1/auth/logout-all", { method: "POST" });
    } finally {
      csrfToken = null;
    }
  },

  async changePassword(req: ChangePasswordRequest): Promise<ChangePasswordResponse> {
    const res = await fetchJson<ChangePasswordResponse>("/api/v1/auth/password", {
      method: "POST",
      body: req,
    });
    if (res?.requiresReauth !== false) {
      csrfToken = null;
    }
    return res ?? { ok: true, requiresReauth: true };
  },

  // --- Capabilities & System ---
  async getCapabilities(): Promise<PlatformCapabilities> {
    return fetchJson<PlatformCapabilities>("/api/v1/capabilities");
  },

  async getSystemInfo(): Promise<SystemInfo> {
    return fetchJson<SystemInfo>("/api/v1/system/info");
  },

  async getSystemDiagnostics(): Promise<SystemDiagnostics> {
    return fetchJson<SystemDiagnostics>("/api/v1/system/diagnostics");
  },

  async exportSystemBackup(): Promise<string> {
    return downloadBinaryFile("/api/v1/system/backup", `surge-server-backup-${Date.now()}.json`);
  },

  async restoreSystemBackup(backupPayload: unknown): Promise<SystemRestoreResult> {
    const res = await fetchJson<SystemRestoreResult>("/api/v1/system/restore", {
      method: "POST",
      body: backupPayload,
    });
    if (typeof res.profileRevision === "number") latestProfileRevision = res.profileRevision;
    if (typeof res.networkRevision === "number") latestNetworkRevision = res.networkRevision;
    return res;
  },

  // --- Runtime & Engine ---
  async getRuntimeStatus(): Promise<RuntimeStatus> {
    const status = await fetchJson<RuntimeStatus>("/api/v1/status");
    if (typeof status.profileRevision === "number") latestProfileRevision = Math.max(latestProfileRevision, status.profileRevision);
    if (typeof status.networkRevision === "number") latestNetworkRevision = Math.max(latestNetworkRevision, status.networkRevision);
    return status;
  },

  async clearLastError(): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/status/clear-error", { method: "POST" });
  },

  async startEngine(): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/engine/start", { method: "POST" });
  },

  async stopEngine(): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/engine/stop", { method: "POST" });
  },

  async restartEngine(): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/engine/restart", { method: "POST" });
  },

  // --- Telemetry / Rules / Connections ---
  async getTelemetrySnapshot(): Promise<TelemetrySnapshot> {
    return fetchJson<TelemetrySnapshot>("/api/v1/telemetry");
  },

  async clearRecentRequests(): Promise<void> {
    await fetchJson<void>("/api/v1/requests", { method: "DELETE" });
  },

  async getRequestBody(requestId: string, phase: HttpHeaderPhase): Promise<CapturedBodyPayload | null> {
    return fetchJson<CapturedBodyPayload | null>(
      `/api/v1/requests/${encodeURIComponent(requestId)}/body?phase=${encodeURIComponent(phase)}`,
      { allow404Null: true }
    );
  },

  async revealRequestHeader(requestId: string, phase: HttpHeaderPhase, headerIndex: number): Promise<RawHeaderEntry | null> {
    return fetchJson<RawHeaderEntry | null>(
      `/api/v1/requests/${encodeURIComponent(requestId)}/reveal-header`,
      {
        method: "POST",
        body: { phase, headerIndex },
        allow404Null: true,
      }
    );
  },

  async closeActiveConnection(connId: string): Promise<void> {
    await fetchJson<void>(`/api/v1/connections/${encodeURIComponent(connId)}`, { method: "DELETE" });
  },

  async evaluateRuleTrace(input: RuleEvalInput): Promise<RuleTraceResult> {
    return fetchJson<RuleTraceResult>("/api/v1/rules/evaluate", { method: "POST", body: input });
  },

  // --- Outbound & Policies ---
  async setOutboundMode(mode: OutboundMode): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/runtime/outbound-mode", {
      method: "PUT",
      body: { mode },
    });
  },

  async selectPolicyGroup(groupName: string, policyName: string): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>(`/api/v1/policies/${encodeURIComponent(groupName)}/selection`, {
      method: "PUT",
      body: { policyName },
    });
  },

  async testGroupLatencies(groupName: string): Promise<Record<string, number | null>> {
    return fetchJson<Record<string, number | null>>(
      `/api/v1/policies/${encodeURIComponent(groupName)}/delay-test`,
      { method: "POST", timeoutMs: 60_000 }
    );
  },

  // --- Profiles & Modules ---
  async listProfilesDetailed(): Promise<ProfileListResponse> {
    const res = await fetchJson<ProfileListResponse>("/api/v1/profiles");
    if (typeof res.profileRevision === "number") latestProfileRevision = Math.max(latestProfileRevision, res.profileRevision);
    return res;
  },

  async listProfiles(): Promise<string[]> {
    const res = await webBridge.listProfilesDetailed();
    return res.profiles;
  },

  async getProfileSummary(): Promise<ProfileSummary> {
    const summary = await fetchJson<ProfileSummary>("/api/v1/profiles/active");
    if (typeof summary.profileRevision === "number") {
      latestProfileRevision = Math.max(latestProfileRevision, summary.profileRevision);
    }
    return summary;
  },

  async validateProfile(rawContent: string): Promise<ValidateProfileResult> {
    return fetchJson<ValidateProfileResult>("/api/v1/profiles/validate", {
      method: "POST",
      body: { rawContent },
    });
  },

  async saveProfile(profileName: string, rawContent: string, expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>(`/api/v1/profiles/${encodeURIComponent(profileName)}`, {
      method: "PUT",
      body: { rawContent, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async switchProfile(profileName: string, expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>("/api/v1/profiles/active", {
      method: "POST",
      body: { profileName, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async deleteProfile(profileName: string, expectedRevision?: number): Promise<string[]> {
    const rev = expectedRevision ?? latestProfileRevision;
    const res = await fetchJson<{ profiles: string[]; profileRevision?: number }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}?expectedRevision=${encodeURIComponent(String(rev))}`,
      {
        method: "DELETE",
        body: { expectedRevision: rev },
        conflictResource: "profile",
        expectedRevision: rev,
      }
    );
    if (typeof res.profileRevision === "number") latestProfileRevision = res.profileRevision;
    return res.profiles;
  },

  async exportProfileConf(profileName: string): Promise<string> {
    return downloadBinaryFile(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/export`,
      profileName.endsWith(".conf") ? profileName : `${profileName}.conf`
    );
  },

  async importProfileFromUrl(url: string, profileName?: string | null, expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>("/api/v1/profiles/import-url", {
      method: "POST",
      body: { url, profileName: profileName ?? null, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
      timeoutMs: 60_000,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async updateManagedProfile(expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>("/api/v1/profiles/active/update-managed", {
      method: "POST",
      body: { expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
      timeoutMs: 60_000,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async listAppliedModules(): Promise<AppliedModuleRecord[]> {
    const res = await fetchJson<{ modules: AppliedModuleRecord[]; profileRevision?: number } | AppliedModuleRecord[]>(
      "/api/v1/modules"
    );
    if (Array.isArray(res)) return res;
    if (typeof res.profileRevision === "number") latestProfileRevision = Math.max(latestProfileRevision, res.profileRevision);
    return res.modules ?? [];
  },

  async applySgmodule(
    moduleText: string,
    args: Record<string, string>,
    expectedRevision?: number
  ): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>("/api/v1/modules", {
      method: "POST",
      body: { moduleText, args, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async toggleAppliedModule(
    moduleId: string,
    enabled: boolean,
    expectedRevision?: number
  ): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>(`/api/v1/modules/${encodeURIComponent(moduleId)}`, {
      method: "PATCH",
      body: { enabled, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async removeAppliedModule(moduleId: string, expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>(
      `/api/v1/modules/${encodeURIComponent(moduleId)}?expectedRevision=${encodeURIComponent(String(rev))}`,
      {
        method: "DELETE",
        body: { expectedRevision: rev },
        conflictResource: "profile",
        expectedRevision: rev,
      }
    );
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  // --- External Resources ---
  async getExternalResourcesStatus(): Promise<ExternalResourcesSnapshot> {
    return fetchJson<ExternalResourcesSnapshot>("/api/v1/resources");
  },

  async refreshExternalResources(payload: {
    scope: "all" | "kinds" | "single";
    kinds?: ExternalResourceKind[];
    resourceId?: string;
    force?: boolean;
  }): Promise<ExternalResourceRefreshResult> {
    const res = await fetchJson<ExternalResourceRefreshResult>("/api/v1/resources/refresh", {
      method: "POST",
      body: payload,
      timeoutMs: 60_000,
    });
    if (typeof res.profileRevision === "number") {
      latestProfileRevision = Math.max(latestProfileRevision, res.profileRevision);
    }
    return res;
  },

  // --- MITM & Scripts ---
  async setMitmEnabled(enabled: boolean): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/mitm/enabled", {
      method: "PUT",
      body: { enabled },
    });
  },

  async setHttpCaptureEnabled(enabled: boolean): Promise<RuntimeStatus> {
    return fetchJson<RuntimeStatus>("/api/v1/mitm/capture", {
      method: "PUT",
      body: { enabled },
    });
  },

  async addMitmHostname(hostname: string, expectedRevision?: number): Promise<ProfileSummary> {
    const rev = expectedRevision ?? latestProfileRevision;
    const summary = await fetchJson<ProfileSummary>("/api/v1/mitm/hostnames", {
      method: "POST",
      body: { hostname, expectedRevision: rev },
      conflictResource: "profile",
      expectedRevision: rev,
    });
    if (typeof summary.profileRevision === "number") latestProfileRevision = summary.profileRevision;
    return summary;
  },

  async getMitmCaStatus(): Promise<MitmCaInfo> {
    return fetchJson<MitmCaInfo>("/api/v1/mitm/ca");
  },

  async generateMitmCa(forceReset?: boolean): Promise<MitmCaInfo> {
    return fetchJson<MitmCaInfo>("/api/v1/mitm/ca/generate", {
      method: "POST",
      body: { forceReset: Boolean(forceReset) },
    });
  },

  async downloadMitmCaPem(): Promise<string> {
    return downloadBinaryFile("/api/v1/mitm/ca/pem", "surge-mitm-ca.crt");
  },

  async getScriptLogs(scriptName?: string): Promise<ScriptLogsSnapshot> {
    const qs = scriptName ? `?scriptName=${encodeURIComponent(scriptName)}` : "";
    return fetchJson<ScriptLogsSnapshot>(`/api/v1/scripts/logs${qs}`);
  },

  async clearScriptLogs(): Promise<void> {
    await fetchJson<void>("/api/v1/scripts/logs", { method: "DELETE" });
  },

  async listPersistentStoreEntries(): Promise<PersistentStoreEntrySummary[]> {
    return fetchJson<PersistentStoreEntrySummary[]>("/api/v1/scripts/store");
  },

  async deletePersistentStoreKey(key: string): Promise<boolean> {
    const res = await fetchJson<{ deleted: boolean }>("/api/v1/scripts/store/delete", {
      method: "POST",
      body: { key },
    });
    return Boolean(res?.deleted);
  },

  async clearPersistentStore(): Promise<void> {
    await fetchJson<void>("/api/v1/scripts/store", { method: "DELETE" });
  },

  // --- Network Ingress & LAN Bypass Gateway ---
  async setLocalTun(enabled: boolean, expectedRevision?: number): Promise<RuntimeStatus> {
    const rev = expectedRevision ?? latestNetworkRevision;
    const status = await fetchJson<RuntimeStatus>("/api/v1/network/local-tun", {
      method: "PUT",
      body: { enabled, expectedRevision: rev },
      conflictResource: "network",
      expectedRevision: rev,
    });
    if (typeof status.networkRevision === "number") latestNetworkRevision = status.networkRevision;
    return status;
  },

  async setExplicitProxy(
    req: ExplicitProxyUpdateRequest
  ): Promise<GatewayConfigUpdateResponse | GatewayOverviewResponse | GatewayStatus | RuntimeStatus> {
    const rev = req.expectedRevision ?? latestNetworkRevision;
    const res = await fetchJson<GatewayConfigUpdateResponse | GatewayOverviewResponse | GatewayStatus | RuntimeStatus>(
      "/api/v1/network/explicit-proxy",
      {
        method: "PUT",
        body: { ...req, expectedRevision: rev },
        conflictResource: "network",
        expectedRevision: rev,
      }
    );
    if ("status" in res && res.status && typeof res.status.networkRevision === "number") {
      latestNetworkRevision = res.status.networkRevision;
    } else if ("networkRevision" in res && typeof res.networkRevision === "number") {
      latestNetworkRevision = res.networkRevision;
    }
    return res;
  },

  async getGatewayOverview(): Promise<GatewayOverviewResponse> {
    const res = await fetchJson<GatewayOverviewResponse>("/api/v1/gateway");
    if (typeof res.networkRevision === "number") {
      latestNetworkRevision = Math.max(latestNetworkRevision, res.networkRevision);
    }
    return res;
  },

  async preflightGateway(candidate: GatewayConfig): Promise<PreflightReport> {
    return fetchJson<PreflightReport>("/api/v1/gateway/preflight", {
      method: "POST",
      body: { candidate },
    });
  },

  async updateGatewayConfig(req: GatewayConfigUpdateRequest): Promise<GatewayConfigUpdateResponse> {
    const rev = req.expectedRevision ?? latestNetworkRevision;
    const res = await fetchJson<GatewayConfigUpdateResponse>("/api/v1/gateway/config", {
      method: "PUT",
      body: { ...req, expectedRevision: rev },
      conflictResource: "network",
      expectedRevision: rev,
    });
    if (typeof res.status?.networkRevision === "number") {
      latestNetworkRevision = res.status.networkRevision;
    }
    return res;
  },

  async confirmGatewayTrial(trialId: string): Promise<TrialConfirmResponse> {
    const res = await fetchJson<TrialConfirmResponse>("/api/v1/gateway/trial/confirm", {
      method: "POST",
      body: { trialId },
    });
    if (typeof res.networkRevision === "number") {
      latestNetworkRevision = res.networkRevision;
    }
    return res;
  },

  async rollbackGatewayTrial(trialId?: string): Promise<TrialRollbackResponse> {
    const res = await fetchJson<TrialRollbackResponse>("/api/v1/gateway/trial/rollback", {
      method: "POST",
      body: trialId ? { trialId } : {},
    });
    if (typeof res.status?.networkRevision === "number") {
      latestNetworkRevision = res.status.networkRevision;
    }
    return res;
  },

  async setGatewayFallback(req: FallbackOverrideRequest): Promise<GatewayStatus> {
    const res = await fetchJson<GatewayStatus>("/api/v1/gateway/fallback", {
      method: "POST",
      body: req,
    });
    if (typeof res.networkRevision === "number") {
      latestNetworkRevision = res.networkRevision;
    }
    return res;
  },

  async setIpv6Confirmation(confirmedIpv4Only: boolean): Promise<GatewayStatus> {
    const res = await fetchJson<GatewayStatus>("/api/v1/gateway/ipv6-confirm", {
      method: "POST",
      body: { confirmedIpv4Only },
    });
    if (typeof res.networkRevision === "number") {
      latestNetworkRevision = res.networkRevision;
    }
    return res;
  },

  // --- Management Server TLS & Preferences ---
  async getServerTlsInfo(): Promise<TlsCertInfo> {
    return fetchJson<TlsCertInfo>("/api/v1/server/tls");
  },

  async uploadServerTls(req: TlsCertUploadRequest): Promise<TlsCertInfo> {
    return fetchJson<TlsCertInfo>("/api/v1/server/tls", {
      method: "PUT",
      body: req,
    });
  },

  async getServerPreferences(): Promise<ServerPreferences> {
    const prefs = await fetchJson<ServerPreferences>("/api/v1/server/preferences");
    if (typeof prefs.serverPrefsRevision === "number") {
      latestServerPrefsRevision = Math.max(latestServerPrefsRevision, prefs.serverPrefsRevision);
    }
    return prefs;
  },

  async updateServerPreferences(
    req: ServerPreferencesUpdateRequest
  ): Promise<ServerPreferencesUpdateResponse> {
    const rev = req.expectedRevision ?? latestServerPrefsRevision;
    const res = await fetchJson<ServerPreferencesUpdateResponse>(
      "/api/v1/server/preferences",
      {
        method: "PUT",
        body: { ...req, expectedRevision: rev },
        conflictResource: "serverPrefs",
        expectedRevision: rev,
      }
    );
    if (typeof res.serverPrefsRevision === "number") {
      latestServerPrefsRevision = res.serverPrefsRevision;
    }
    return res;
  },
};
