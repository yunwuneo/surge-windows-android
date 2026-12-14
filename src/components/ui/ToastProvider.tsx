import { useCallback, useContext, useEffect, useRef, useState, createContext, type ReactNode } from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { Button } from "./Button";

export type ToastTone = "success" | "info" | "warning" | "error";

export interface ToastOptions {
  message: string;
  tone?: ToastTone;
  durationMs?: number;
  action?: { label: string; onClick: () => void };
}

type Toast = ToastOptions & { id: number };

const ToastContext = createContext<((toast: ToastOptions) => void) | null>(null);
const TONES = {
  success: { Icon: CheckCircle2, color: "text-green-fg" },
  info: { Icon: Info, color: "text-accent-fg" },
  warning: { Icon: AlertTriangle, color: "text-orange-fg" },
  error: { Icon: AlertCircle, color: "text-red-fg" },
};

export function useToast() {
  const showToast = useContext(ToastContext);
  if (!showToast) throw new Error("useToast must be used within ToastProvider");
  return showToast;
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextId = useRef(0);
  const showToast = useCallback((toast: ToastOptions) => {
    const id = ++nextId.current;
    setToasts((current) => [...current.slice(-2), { ...toast, id }]);
  }, []);
  const dismiss = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  return (
    <ToastContext.Provider value={showToast}>
      {children}
      <div className="pointer-events-none fixed right-4 bottom-4 max-md:inset-x-3 max-md:right-3 max-md:bottom-[calc(var(--mobile-tabbar-h)+var(--safe-bottom)+0.75rem)] max-md:w-auto z-30 flex w-[min(24rem,calc(100%-2rem))] flex-col gap-2" role="region" aria-label="操作通知">
        {toasts.map((toast) => <ToastItem key={toast.id} toast={toast} onDismiss={dismiss} />)}
      </div>
    </ToastContext.Provider>
  );
}

function ToastItem({ toast, onDismiss }: { toast: Toast; onDismiss: (id: number) => void }) {
  const { id, message, action, tone = "info" } = toast;
  const { Icon, color } = TONES[tone];
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const remaining = useRef(toast.durationMs ?? (tone === "error" ? 5000 : 3200));
  const paused = hovered || focused;

  useEffect(() => {
    if (paused) return;
    const started = performance.now();
    const timer = window.setTimeout(() => onDismiss(id), remaining.current);
    return () => {
      window.clearTimeout(timer);
      remaining.current = Math.max(0, remaining.current - (performance.now() - started));
    };
  }, [id, onDismiss, paused]);

  return (
    <div
      className="toast-enter pointer-events-auto flex items-start gap-2.5 rounded-xl border border-outline-strong bg-surface-raised px-3 py-2.5 text-xs shadow-overlay"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onFocus={() => setFocused(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setFocused(false);
      }}
    >
      <Icon className={`mt-px size-4 shrink-0 ${color}`} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <div role={tone === "error" ? "alert" : "status"} className="wrap-anywhere text-label select-text">
          {message}
        </div>
        {action && (
          <Button variant="plain" className="mt-1 -ml-2.5 text-accent-fg!" onClick={() => {
            onDismiss(id);
            action.onClick();
          }}>{action.label}</Button>
        )}
      </div>
      <Button variant="plain" square className="-my-1 -mr-1 shrink-0" aria-label="关闭通知" onClick={() => onDismiss(id)}>
        <X className="size-3.5" aria-hidden="true" />
      </Button>
    </div>
  );
}
