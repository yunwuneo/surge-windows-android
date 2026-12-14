/// <reference types="vite/client" />
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertCircle,
  Check,
  ChevronDown,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Monitor,
  Moon,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { isTauriRuntime } from "../lib/bridge";
import { DEFAULT_LINUX_CAPABILITIES, DESKTOP_CAPABILITIES, type PlatformCapabilities } from "../lib/capabilities";
import { UNOFFICIAL_BADGE_FULL } from "../lib/disclaimer";
import { useDrafts } from "../lib/draftStore";
import type { ThemePreference } from "../lib/theme";
import { useVisualViewportKeyboard } from "../lib/viewport";
import {
  isDevMockEnabled,
  isRateLimitError,
  isUnauthorizedError,
  webBridge,
} from "../lib/webBridge";
import type { AuthStatus, SessionInfo } from "../types/server";
import { Banner, Button, Card, cn, Field, SegmentedControl, Tag, TextField, useToast } from "./ui";

const AUTH_THEME_OPTIONS = [
  { value: "system" as const, label: <Monitor className="size-3.5" aria-hidden="true" />, title: "跟随系统" },
  { value: "light" as const, label: <Sun className="size-3.5" aria-hidden="true" />, title: "浅色" },
  { value: "dark" as const, label: <Moon className="size-3.5" aria-hidden="true" />, title: "深色" },
];

export interface AuthGateProps {
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  logoutSignal: number;
  onCapabilitiesReady: (caps: PlatformCapabilities, session: SessionInfo | null) => void;
  onReauthenticated: (session: SessionInfo) => void;
  children: ReactNode;
}

type GatePhase = "loading" | "unreachable" | "needs_bootstrap" | "unauthenticated" | "authenticated";

function formatGroupedFingerprint(fp: string): string {
  const clean = fp.replace(/[^0-9a-fA-F]/g, "").toUpperCase();
  if (!clean) return fp;
  return clean.match(/.{1,4}/g)?.join(" ") ?? clean;
}

function evaluatePasswordStrength(password: string): { level: 0 | 1 | 2 | 3 | 4; label: string; tone: string } {
  if (!password) return { level: 0, label: "请输入 12–128 位管理员密码", tone: "text-secondary" };
  let score = 0;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  if (classes >= 2) score += 1;
  if (classes >= 3 && password.length >= 12) score += 1;
  if (password.length < 12) return { level: 1, label: "长度不足（至少 12 位）", tone: "text-red-fg" };
  if (score <= 2) return { level: 2, label: "强度一般 · 建议混合大小写/数字/符号", tone: "text-orange-fg" };
  if (score === 3) return { level: 3, label: "强度良好", tone: "text-accent-fg" };
  return { level: 4, label: "强度优秀", tone: "text-green-fg" };
}

function useCountdown(initialSeconds = 0) {
  const [seconds, setSeconds] = useState(initialSeconds);
  useEffect(() => {
    if (seconds <= 0) return;
    const timer = window.setInterval(() => {
      setSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [seconds > 0]);
  return [seconds, setSeconds] as const;
}

export function AuthGate({
  theme,
  onThemeChange,
  logoutSignal,
  onCapabilitiesReady,
  onReauthenticated,
  children,
}: AuthGateProps) {
  const tauri = isTauriRuntime();
  const devMock = import.meta.env.DEV && !tauri && isDevMockEnabled();
  const bypassAuth = tauri || devMock;

  const [phase, setPhase] = useState<GatePhase>(bypassAuth ? "authenticated" : "loading");
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);
  const [reauthOpen, setReauthOpen] = useState(false);
  const initializedRef = useRef(false);

  const loadAuthenticatedContext = useCallback(async (): Promise<void> => {
    const [session, caps] = await Promise.all([
      webBridge.getSession().catch(() => null),
      webBridge.getCapabilities().catch(() => DEFAULT_LINUX_CAPABILITIES),
    ]);
    onCapabilitiesReady(caps, session);
    setPhase("authenticated");
  }, [onCapabilitiesReady]);

  const probeAuthStatus = useCallback(async () => {
    if (bypassAuth) {
      if (tauri) {
        onCapabilitiesReady(DESKTOP_CAPABILITIES, null);
      } else if (import.meta.env.DEV) {
        onCapabilitiesReady(
          {
            ...DEFAULT_LINUX_CAPABILITIES,
            version: "0.1.1-dev",
            gatewayHostReady: true,
            localTunCapable: true,
            hostname: "dev-mock-host",
          },
          null
        );
      }
      setPhase("authenticated");
      return;
    }

    setPhase("loading");
    setBootError(null);
    try {
      const st = await webBridge.getAuthStatus();
      setAuthStatus(st);
      if (!st.initialized) {
        setPhase("needs_bootstrap");
      } else if (!st.authenticated) {
        setPhase("unauthenticated");
      } else {
        await loadAuthenticatedContext();
      }
    } catch (error) {
      setBootError(error instanceof Error ? error.message : String(error));
      setPhase("unreachable");
    }
  }, [bypassAuth, loadAuthenticatedContext, onCapabilitiesReady, tauri]);

  useEffect(() => {
    if (initializedRef.current) return;
    initializedRef.current = true;
    void probeAuthStatus();
  }, [probeAuthStatus]);

  // Listen to explicit logout signal from App
  const lastLogoutSignal = useRef(logoutSignal);
  useEffect(() => {
    if (logoutSignal === lastLogoutSignal.current) return;
    lastLogoutSignal.current = logoutSignal;
    if (bypassAuth) return;
    setReauthOpen(false);
    setPhase("unauthenticated");
    void webBridge.getAuthStatus().then(setAuthStatus).catch(() => {});
  }, [bypassAuth, logoutSignal]);

  // Subscribe to runtime 401 session expiration — keep children mounted to preserve drafts!
  useEffect(() => {
    if (bypassAuth) return;
    return webBridge.onUnauthorized(() => {
      setPhase((current) => {
        if (current === "authenticated") {
          setReauthOpen(true);
        }
        return current;
      });
    });
  }, [bypassAuth]);

  if (phase === "loading") {
    return (
      <div className="flex h-[100dvh] w-full flex-col overflow-y-auto bg-backdrop px-4 py-6 text-primary">
        <div className="mx-auto my-auto flex shrink-0 items-center gap-3 rounded-panel border border-outline bg-panel-solid px-5 py-4 shadow-panel">
          <Loader2 className="size-5 animate-spin text-accent-fg motion-reduce:animate-none" aria-hidden="true" />
          <div className="text-body font-medium">正在连接 Surge 管理服务…</div>
        </div>
      </div>
    );
  }

  if (phase === "unreachable") {
    return (
      <div className="flex h-[100dvh] w-full flex-col overflow-y-auto bg-backdrop px-4 py-6 text-primary">
        <div className="mx-auto my-auto w-full max-w-[400px] shrink-0 space-y-4 rounded-panel border border-outline-strong bg-panel-solid p-6 shadow-overlay">
          <div className="flex items-center gap-3">
            <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-red/10 text-red-fg">
              <AlertCircle className="size-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h1 className="font-display text-body font-semibold">无法连接管理服务</h1>
              <p className="text-xs text-secondary">请确认 surge-webd 已启动且当前浏览器访问地址正确</p>
            </div>
          </div>
          {bootError && <Banner tone="red">{bootError}</Banner>}
          <Button variant="primary" size="lg" block icon={<RefreshCw className="size-4" />} onClick={() => void probeAuthStatus()}>
            重新连接
          </Button>
        </div>
      </div>
    );
  }

  if (phase === "needs_bootstrap") {
    return (
      <BootstrapSetupView
        authStatus={authStatus}
        theme={theme}
        onThemeChange={onThemeChange}
        onCompleted={async (session) => {
          const caps = await webBridge.getCapabilities().catch(() => DEFAULT_LINUX_CAPABILITIES);
          onCapabilitiesReady(caps, session);
          setPhase("authenticated");
        }}
      />
    );
  }

  if (phase === "unauthenticated") {
    return (
      <LoginView
        authStatus={authStatus}
        theme={theme}
        onThemeChange={onThemeChange}
        onSuccess={async (session) => {
          const caps = await webBridge.getCapabilities().catch(() => DEFAULT_LINUX_CAPABILITIES);
          onCapabilitiesReady(caps, session);
          setPhase("authenticated");
        }}
      />
    );
  }

  return (
    <>
      {children}
      {!bypassAuth && reauthOpen && (
        <ReauthModal
          open={reauthOpen}
          hostname={authStatus?.hostname}
          onSuccess={(session) => {
            setReauthOpen(false);
            onReauthenticated(session);
          }}
        />
      )}
    </>
  );
}

function CopyCommandLine({ command, label }: { command: string; label?: string }) {
  const showToast = useToast();
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      showToast({ tone: "success", message: label ? `已复制${label}` : "已复制命令" });
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      showToast({ tone: "error", message: "无法复制到剪贴板" });
    }
  };

  return (
    <div className="flex items-center gap-2 rounded-md border border-outline bg-field px-2.5 py-1.5">
      <code className="min-w-0 flex-1 font-mono text-caption wrap-anywhere text-primary select-text">
        {command}
      </code>
      <Button
        variant="plain"
        square
        aria-label={label ? `复制${label}` : "复制命令"}
        onClick={() => void handleCopy()}
        className="shrink-0"
      >
        {copied ? <Check className="size-3.5 text-green-fg" /> : <Copy className="size-3.5" />}
      </Button>
    </div>
  );
}

function BootstrapSetupView({
  authStatus,
  theme,
  onThemeChange,
  onCompleted,
}: {
  authStatus: AuthStatus | null;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  onCompleted: (session: SessionInfo) => Promise<void>;
}) {
  const showToast = useToast();
  const { keyboardOpen, viewportHeight, offsetTop } = useVisualViewportKeyboard();
  const [token, setToken] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [certExpanded, setCertExpanded] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cooldown, setCooldown] = useCountdown(0);

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);
  const passwordMismatch = confirmPassword.length > 0 && password !== confirmPassword;
  const lengthInvalid = password.length > 0 && (password.length < 12 || password.length > 128);
  const canSubmit =
    !submitting &&
    cooldown === 0 &&
    token.trim().length > 0 &&
    password.length >= 12 &&
    password.length <= 128 &&
    password === confirmPassword;

  const groupedFingerprint = authStatus?.tlsFingerprint
    ? formatGroupedFingerprint(authStatus.tlsFingerprint)
    : null;

  const copyFingerprint = async () => {
    if (!authStatus?.tlsFingerprint) return;
    try {
      await navigator.clipboard.writeText(authStatus.tlsFingerprint);
      showToast({ tone: "success", message: "已复制管理证书 SHA-256 指纹" });
    } catch {
      showToast({ tone: "error", message: "无法复制指纹" });
    }
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    try {
      const session = await webBridge.setupAuth({
        bootstrapToken: token.trim(),
        password,
      });
      await onCompleted(session);
    } catch (err) {
      if (isRateLimitError(err)) {
        setCooldown(err.retryAfterSecs);
        setError(`尝试过于频繁，请在 ${err.retryAfterSecs} 秒后重试`);
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="flex h-[100dvh] w-full flex-col overflow-y-auto bg-backdrop pt-[max(0.75rem,var(--safe-top))] pr-[max(1rem,var(--safe-right))] pb-[max(1.5rem,var(--safe-bottom))] pl-[max(1rem,var(--safe-left))] text-primary"
      style={
        keyboardOpen && viewportHeight !== null
          ? {
              height: `${viewportHeight}px`,
              transform: offsetTop > 0 ? `translateY(${offsetTop}px)` : undefined,
            }
          : undefined
      }
    >
      <div className="mx-auto flex w-full max-w-[440px] shrink-0 justify-end pb-3">
        <SegmentedControl
          size="sm"
          aria-label="外观主题"
          options={AUTH_THEME_OPTIONS}
          value={theme}
          onChange={onThemeChange}
        />
      </div>

      <div className="mx-auto my-auto w-full max-w-[440px] shrink-0 space-y-4 rounded-panel border border-outline-strong bg-panel-solid p-5 shadow-overlay sm:p-6">
        <header className="flex items-start gap-3">
          <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-accent/20 bg-selected-soft text-accent-fg">
            <Radio className="size-5" aria-hidden="true" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <h1 className="font-display text-metric-md font-semibold tracking-tight">Surge for Linux Server</h1>
              <Tag tone="orange">{UNOFFICIAL_BADGE_FULL}</Tag>
              {authStatus?.version && <Tag mono>v{authStatus.version}</Tag>}
            </div>
            <p className="mt-0.5 text-xs text-secondary">首次初始化管理凭据 · 仅限单管理员本机认领</p>
          </div>
        </header>

        {/* HTTPS Management Certificate Fingerprint Verification Card */}
        <Card className="overflow-hidden bg-surface-subtle">
          <button
            type="button"
            aria-expanded={certExpanded}
            onClick={() => setCertExpanded((v) => !v)}
            className="flex min-h-11 w-full items-center justify-between gap-2 px-3.5 py-2 text-left text-xs font-medium text-primary hover:bg-hover"
          >
            <span className="flex items-center gap-2">
              <ShieldCheck className="size-4 shrink-0 text-teal-fg" aria-hidden="true" />
              <span>HTTPS 管理证书指纹核对</span>
              <Tag tone={authStatus?.tlsSelfSigned === false ? "green" : "gray"}>
                {authStatus?.tlsSelfSigned === false ? "自定义证书" : "自签证书"}
              </Tag>
            </span>
            <ChevronDown className={cn("size-4 shrink-0 text-secondary transition-transform", certExpanded && "rotate-180")} />
          </button>
          {certExpanded && (
            <div className="space-y-2 border-t border-separator px-3.5 py-2.5 text-xs">
              {groupedFingerprint ? (
                <div className="flex items-start gap-2 rounded-md border border-outline bg-field px-2.5 py-2">
                  <div className="min-w-0 flex-1">
                    <div className="text-caption text-secondary">SHA-256 指纹</div>
                    <div className="mt-0.5 font-mono text-caption leading-relaxed break-all select-text text-primary tabular-nums">
                      {groupedFingerprint}
                    </div>
                  </div>
                  <Button
                    variant="plain"
                    square
                    aria-label="复制管理证书 SHA-256 指纹"
                    onClick={() => void copyFingerprint()}
                    icon={<Copy className="size-3.5" />}
                  />
                </div>
              ) : (
                <p className="text-caption text-secondary">
                  请在浏览器地址栏证书详情中核对 SHA-256 指纹。
                </p>
              )}
              <p className="text-caption leading-relaxed text-secondary">
                输入密码前，请在 Linux 本机终端核对以上指纹以防局域网中间人劫持。此证书仅用于 WebUI 管理通道，独立于 MITM CA。
              </p>
              <CopyCommandLine command="sudo surge-server web cert-info" label="证书核对命令" />
            </div>
          )}
        </Card>

        {error && (
          <div aria-live="assertive">
            <Banner tone={cooldown > 0 ? "orange" : "red"} icon={<ShieldAlert className="size-4" />}>
              {cooldown > 0 ? (
                <span className="tabular-nums">
                  请求过于频繁，请在 <strong>{cooldown} 秒</strong> 后重试
                </span>
              ) : (
                error
              )}
            </Banner>
          </div>
        )}

        <form className="space-y-3.5" onSubmit={(e) => void handleSubmit(e)}>
          <div className="space-y-1.5">
            <Field label="一次性初始化凭据（Bootstrap Token）">
              <TextField
                fieldSize="lg"
                mono
                type={showToken ? "text" : "password"}
                autoComplete="one-time-code"
                spellCheck={false}
                placeholder="粘贴 Linux 本机终端输出的一次性令牌"
                value={token}
                disabled={submitting}
                onChange={(e) => setToken(e.target.value)}
                trailing={
                  <button
                    type="button"
                    aria-label={showToken ? "隐藏初始化凭据" : "显示初始化凭据"}
                    onClick={() => setShowToken((v) => !v)}
                    className="touch-target flex size-9 items-center justify-center rounded-md text-secondary hover:text-primary"
                  >
                    {showToken ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                  </button>
                }
              />
            </Field>
            <p className="text-caption text-secondary">
              一次性有效，防止局域网其他设备抢先初始化。在本机执行以下命令查看：
            </p>
            <CopyCommandLine command="sudo surge-server web bootstrap-token" label="令牌查看命令" />
          </div>

          <div className="space-y-1.5">
            <Field label="管理员密码（12–128 字符）">
              <TextField
                fieldSize="lg"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                placeholder="设置高强度管理员密码"
                value={password}
                disabled={submitting}
                onChange={(e) => setPassword(e.target.value)}
                trailing={
                  <button
                    type="button"
                    aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    onClick={() => setShowPassword((v) => !v)}
                    className="touch-target flex size-9 items-center justify-center rounded-md text-secondary hover:text-primary"
                  >
                    {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                  </button>
                }
              />
            </Field>
            <div className="space-y-1">
              <div className="grid grid-cols-4 gap-1" aria-hidden="true">
                {[1, 2, 3, 4].map((seg) => (
                  <span
                    key={seg}
                    className={cn(
                      "h-1 rounded-full transition-colors",
                      strength.level >= seg
                        ? strength.level === 1
                          ? "bg-red"
                          : strength.level === 2
                            ? "bg-orange"
                            : strength.level === 3
                              ? "bg-accent"
                              : "bg-green"
                        : "bg-control"
                    )}
                  />
                ))}
              </div>
              <p className={cn("text-caption", lengthInvalid ? "text-red-fg" : strength.tone)}>
                {password.length > 128 ? "密码长度不能超过 128 位" : strength.label}
              </p>
            </div>
          </div>

          <div className="space-y-1">
            <Field label="确认管理员密码">
              <TextField
                fieldSize="lg"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                placeholder="再次输入管理员密码"
                value={confirmPassword}
                disabled={submitting}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </Field>
            {passwordMismatch && (
              <p role="alert" className="text-caption text-red-fg">两次输入的密码不一致</p>
            )}
          </div>

          <Button
            type="submit"
            variant="primary"
            size="lg"
            block
            disabled={!canSubmit}
            icon={submitting ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" /> : <KeyRound className="size-4" />}
          >
            {cooldown > 0 ? `${cooldown}s 后可重试` : submitting ? "正在初始化…" : "完成初始化并登录"}
          </Button>
        </form>
      </div>
    </div>
  );
}

function LoginView({
  authStatus,
  theme,
  onThemeChange,
  onSuccess,
}: {
  authStatus: AuthStatus | null;
  theme: ThemePreference;
  onThemeChange: (theme: ThemePreference) => void;
  onSuccess: (session: SessionInfo) => Promise<void>;
}) {
  const { keyboardOpen, viewportHeight, offsetTop } = useVisualViewportKeyboard();
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [remainingAttempts, setRemainingAttempts] = useState<number | null>(null);
  const [cooldown, setCooldown] = useCountdown(0);

  const canSubmit = !submitting && cooldown === 0 && password.length > 0;
  const hostSubtitle = [
    authStatus?.hostname || (typeof window !== "undefined" ? window.location.host : ""),
    authStatus?.version ? `v${authStatus.version}` : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    setRemainingAttempts(null);
    try {
      const session = await webBridge.login({ password });
      setPassword("");
      await onSuccess(session);
    } catch (err) {
      if (isRateLimitError(err)) {
        setCooldown(err.retryAfterSecs);
        setRemainingAttempts(err.remainingAttempts);
        setError(err.message);
      } else if (isUnauthorizedError(err)) {
        setRemainingAttempts(err.remainingAttempts);
        setError(err.message || "密码不正确，请重试");
      } else {
        setError(err instanceof Error ? err.message : "密码不正确，请重试");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="flex h-[100dvh] w-full flex-col overflow-y-auto bg-backdrop pt-[max(0.75rem,var(--safe-top))] pr-[max(1rem,var(--safe-right))] pb-[max(1.5rem,var(--safe-bottom))] pl-[max(1rem,var(--safe-left))] text-primary"
      style={
        keyboardOpen && viewportHeight !== null
          ? {
              height: `${viewportHeight}px`,
              transform: offsetTop > 0 ? `translateY(${offsetTop}px)` : undefined,
            }
          : undefined
      }
    >
      <div className="mx-auto flex w-full max-w-[380px] shrink-0 justify-end pb-3">
        <SegmentedControl
          size="sm"
          aria-label="外观主题"
          options={AUTH_THEME_OPTIONS}
          value={theme}
          onChange={onThemeChange}
        />
      </div>

      <div className="mx-auto my-auto w-full max-w-[380px] shrink-0 space-y-4 rounded-panel border border-outline-strong bg-panel-solid p-6 shadow-overlay">
        <header className="flex flex-col items-center text-center">
          <span className="grid size-11 place-items-center rounded-xl border border-accent/20 bg-selected-soft text-accent-fg">
            <Radio className="size-5" aria-hidden="true" />
          </span>
          <h1 className="mt-3 font-display text-metric-md font-semibold tracking-tight">Surge for Linux Server</h1>
          {hostSubtitle && (
            <p className="mt-0.5 max-w-full truncate font-mono text-caption text-secondary">{hostSubtitle}</p>
          )}
          <div className="mt-2">
            <Tag tone="orange">{UNOFFICIAL_BADGE_FULL}</Tag>
          </div>
        </header>

        {(error || cooldown > 0) && (
          <div aria-live="assertive">
            <Banner tone={cooldown > 0 ? "orange" : "red"} icon={<AlertCircle className="size-4" />}>
              {cooldown > 0 ? (
                <span className="tabular-nums">
                  登录尝试过于频繁，请在 <strong>{cooldown} 秒</strong> 后重试
                </span>
              ) : (
                <span>
                  {error}
                  {remainingAttempts !== null && (
                    <span className="ml-1 text-caption opacity-85">（剩余 {remainingAttempts} 次尝试）</span>
                  )}
                </span>
              )}
            </Banner>
          </div>
        )}

        <form className="space-y-3.5" onSubmit={(e) => void handleSubmit(e)}>
          <Field label="管理员密码">
            <TextField
              fieldSize="lg"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              autoFocus
              placeholder="输入管理员密码"
              value={password}
              disabled={submitting}
              onChange={(e) => setPassword(e.target.value)}
              trailing={
                <button
                  type="button"
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                  onClick={() => setShowPassword((v) => !v)}
                  className="touch-target flex size-9 items-center justify-center rounded-md text-secondary hover:text-primary"
                >
                  {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              }
            />
          </Field>

          <Button
            type="submit"
            variant="primary"
            size="lg"
            block
            disabled={!canSubmit}
            icon={submitting ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" /> : <Lock className="size-4" />}
          >
            {cooldown > 0 ? `${cooldown}s 后可重试` : submitting ? "正在验证…" : "登录"}
          </Button>
        </form>

        <details className="rounded-lg border border-outline bg-surface-subtle px-3 py-1.5 text-xs">
          <summary className="flex min-h-11 cursor-pointer items-center font-medium text-secondary hover:text-primary md:min-h-8">
            忘记密码？
          </summary>
          <div className="mt-2 space-y-2 border-t border-separator pt-2 text-caption leading-relaxed text-secondary">
            <p>单管理员模式仅支持在 Linux 本机终端重置密码，重置后旧会话将全部失效：</p>
            <CopyCommandLine command="sudo surge-server web reset-password" label="密码重置命令" />
            <p>重置完成后刷新本页并输入新密码即可登录。</p>
          </div>
        </details>
      </div>
    </div>
  );
}

function ReauthModal({
  open,
  hostname,
  onSuccess,
}: {
  open: boolean;
  hostname?: string | null;
  onSuccess: (session: SessionInfo) => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const drafts = useDrafts();
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [remainingAttempts, setRemainingAttempts] = useState<number | null>(null);
  const [cooldown, setCooldown] = useCountdown(0);

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (open && !modal.open) modal.showModal();
    return () => {
      if (modal.open) modal.close();
    };
  }, [open]);

  const canSubmit = !submitting && cooldown === 0 && password.length > 0;

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    setRemainingAttempts(null);
    try {
      const session = await webBridge.login({ password });
      setPassword("");
      onSuccess(session);
    } catch (err) {
      if (isRateLimitError(err)) {
        setCooldown(err.retryAfterSecs);
        setRemainingAttempts(err.remainingAttempts);
        setError(err.message);
      } else if (isUnauthorizedError(err)) {
        setRemainingAttempts(err.remainingAttempts);
        setError(err.message || "密码不正确，请重试");
      } else {
        setError(err instanceof Error ? err.message : "密码不正确，请重试");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      role="alertdialog"
      aria-modal="true"
      aria-labelledby="reauth-title"
      className="welcome-dialog-onboarding fixed inset-0 m-auto max-h-[calc(100dvh-2rem)] w-[min(25rem,calc(100%-2rem))] overflow-y-auto rounded-panel border border-outline-strong bg-panel-solid p-5 text-primary shadow-overlay"
      onCancel={(event) => event.preventDefault()}
    >
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-orange/15 text-orange-fg">
            <Lock className="size-4" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <h2 id="reauth-title" className="text-body font-semibold">登录会话已过期</h2>
            <p className="mt-0.5 text-xs text-secondary">
              {hostname ? `${hostname} · ` : ""}请重新输入管理员密码以恢复控制连接。
            </p>
          </div>
        </div>

        {drafts.length > 0 && (
          <Banner tone="green" icon={<ShieldCheck className="size-4" />}>
            已为您在内存中保留当前未保存的草稿（{drafts.map((d) => d.label).join("、")}），重新登录后可核对版本并继续保存。
          </Banner>
        )}

        {(error || cooldown > 0) && (
          <div aria-live="assertive">
            <Banner tone={cooldown > 0 ? "orange" : "red"} icon={<AlertCircle className="size-4" />}>
              {cooldown > 0 ? (
                <span className="tabular-nums">
                  登录尝试过于频繁，请在 <strong>{cooldown} 秒</strong> 后重试
                </span>
              ) : (
                <span>
                  {error}
                  {remainingAttempts !== null && (
                    <span className="ml-1 text-caption opacity-85">（剩余 {remainingAttempts} 次尝试）</span>
                  )}
                </span>
              )}
            </Banner>
          </div>
        )}

        <form className="space-y-3" onSubmit={(e) => void handleSubmit(e)}>
          <Field label="管理员密码">
            <TextField
              fieldSize="lg"
              type={showPassword ? "text" : "password"}
              autoComplete="current-password"
              autoFocus
              placeholder="输入管理员密码继续"
              value={password}
              disabled={submitting}
              onChange={(e) => setPassword(e.target.value)}
              trailing={
                <button
                  type="button"
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                  onClick={() => setShowPassword((v) => !v)}
                  className="touch-target flex size-9 items-center justify-center rounded-md text-secondary hover:text-primary"
                >
                  {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                </button>
              }
            />
          </Field>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            block
            disabled={!canSubmit}
            icon={submitting ? <Loader2 className="size-4 animate-spin motion-reduce:animate-none" /> : <Lock className="size-4" />}
          >
            {cooldown > 0 ? `${cooldown}s 后可重试` : submitting ? "正在恢复会话…" : "重新登录并恢复"}
          </Button>
        </form>

        <details className="rounded-lg border border-outline bg-surface-subtle px-3 py-1.5 text-caption text-secondary">
          <summary className="flex min-h-11 cursor-pointer items-center font-medium hover:text-primary md:min-h-8">
            本机重置密码命令
          </summary>
          <div className="mt-2">
            <CopyCommandLine command="sudo surge-server web reset-password" label="密码重置命令" />
          </div>
        </details>
      </div>
    </dialog>
  );
}
