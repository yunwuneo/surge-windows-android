import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Radio, TriangleAlert, X } from "lucide-react";
import { isLinuxServerCapabilities, useCapabilities } from "../lib/capabilities";
import {
  DISCLAIMER_HEADING, DISCLAIMER_SUMMARY, UNOFFICIAL_BADGE_FULL, WELCOME_ACCEPT_BUTTON, WELCOME_ACCEPT_REMINDER,
  WELCOME_CHECKBOX_LABEL, WELCOME_CHECKED_HINT, WELCOME_REVIEW_FOOTER, WELCOME_REVIEW_FOOTER_LINUX,
  WELCOME_REVIEW_HINT, WELCOME_REVIEW_HINT_LINUX, WELCOME_SUBTITLE, WELCOME_SUBTITLE_LINUX,
  WELCOME_TITLE, WELCOME_TITLE_LINUX, WELCOME_UNCHECKED_HINT,
} from "../lib/disclaimer";
import { DisclaimerPoints } from "./DisclaimerPoints";
import { Button, cn, GroupedList, Tag } from "./ui";

interface WelcomeModalProps {
  open: boolean;
  mode: "onboarding" | "review";
  appVersion: string | null;
  onAccept: () => void;
  onClose: () => void;
}

export function WelcomeModal({ open, mode, appVersion, onAccept, onClose }: WelcomeModalProps) {
  const capabilities = useCapabilities();
  const isLinux = isLinuxServerCapabilities(capabilities);
  const dialog = useRef<HTMLDialogElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  const checkbox = useRef<HTMLInputElement>(null);
  const pressedBackdrop = useRef(false);
  const closingByEffectRef = useRef(0);
  const [acknowledged, setAcknowledged] = useState(false);
  const [escapeReminder, setEscapeReminder] = useState(false);
  const onboarding = mode === "onboarding";
  const confirmationHint = acknowledged
    ? (escapeReminder ? WELCOME_ACCEPT_REMINDER : WELCOME_CHECKED_HINT)
    : WELCOME_UNCHECKED_HINT;

  useLayoutEffect(() => {
    const modal = dialog.current;
    if (!open || !modal) return;
    pressedBackdrop.current = false;
    if (onboarding) modal.setAttribute("closedby", "none");
    else modal.removeAttribute("closedby");
    if (!modal.open) modal.showModal();
    const focusTarget = onboarding ? title.current : modal.querySelector<HTMLButtonElement>("#welcome-close");
    focusTarget?.focus({ preventScroll: true });
    return () => {
      modal.removeAttribute("closedby");
      if (modal.open) {
        // The browser dispatches close asynchronously, including after a StrictMode reopen.
        closingByEffectRef.current += 1;
        modal.close();
      }
    };
  }, [open, onboarding]);

  useEffect(() => {
    if (!escapeReminder) return;
    const timer = window.setTimeout(() => setEscapeReminder(false), 2200);
    return () => window.clearTimeout(timer);
  }, [escapeReminder]);

  function handleAccept() {
    if (onboarding && acknowledged) onAccept();
  }

  function remindToConfirm(modal: HTMLDialogElement) {
    setEscapeReminder(true);
    const focusTarget = acknowledged ? modal.querySelector<HTMLButtonElement>("#welcome-accept") : checkbox.current;
    focusTarget?.focus();
  }

  return (
    <dialog
      ref={dialog}
      role={onboarding ? "alertdialog" : undefined}
      aria-modal="true"
      aria-labelledby="welcome-title"
      aria-describedby="welcome-summary"
      className={cn(
        "fixed inset-0 m-auto max-h-[calc(100%-2.5rem)] w-[min(37rem,calc(100%-2rem))] overflow-hidden rounded-panel border border-outline-strong bg-panel-solid text-primary shadow-overlay open:flex open:flex-col",
        onboarding && "welcome-dialog-onboarding",
      )}
      onKeyDown={(event) => {
        if (!onboarding || event.key !== "Escape") return;
        event.preventDefault();
        remindToConfirm(event.currentTarget);
      }}
      onCancel={(event) => {
        event.preventDefault();
        if (onboarding) {
          remindToConfirm(event.currentTarget);
        } else {
          onClose();
        }
      }}
      onClose={(event) => {
        if (closingByEffectRef.current > 0) {
          closingByEffectRef.current -= 1;
          return;
        }
        const modal = event.currentTarget;
        if (!open || modal.open) return;
        if (onboarding) {
          modal.showModal();
          remindToConfirm(modal);
        } else {
          onClose();
        }
      }}
      onPointerDown={(event) => {
        if (onboarding) return;
        const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
        pressedBackdrop.current = event.target === event.currentTarget &&
          (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom);
      }}
      onClick={(event) => {
        if (onboarding) return;
        if (pressedBackdrop.current && event.target === event.currentTarget) onClose();
        pressedBackdrop.current = false;
      }}
    >
      <header className="flex shrink-0 items-start gap-3 border-b border-separator px-6 pt-5 pb-4">
        <span className="grid size-10 shrink-0 place-items-center rounded-xl border border-accent/20 bg-selected-soft text-accent-fg">
          <Radio className="size-5" aria-hidden="true" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <h2 id="welcome-title" ref={title} tabIndex={-1} className="font-display text-metric-md font-semibold tracking-tight text-primary focus:outline-none">
              {isLinux ? WELCOME_TITLE_LINUX : WELCOME_TITLE}
            </h2>
            <Tag tone="orange">{UNOFFICIAL_BADGE_FULL}</Tag>
            {appVersion && <Tag mono>v{appVersion}</Tag>}
          </div>
          <p className="mt-1 text-xs text-secondary">{isLinux ? WELCOME_SUBTITLE_LINUX : WELCOME_SUBTITLE}</p>
        </div>
        {!onboarding && (
          <Button id="welcome-close" variant="plain" square aria-label="关闭欢迎与免责声明" onClick={onClose} className="shrink-0">
            <X className="size-4" aria-hidden="true" />
          </Button>
        )}
      </header>

      <div className="min-h-0 flex-1 space-y-3.5 overflow-y-auto px-6 py-4">
        <div className="flex items-start gap-2.5 rounded-xl border border-orange/30 border-l-[3px] border-l-orange bg-orange/10 px-4 py-3.5 forced-colors:border-[Mark]">
          <TriangleAlert className="mt-0.5 size-5 shrink-0 text-orange-fg" strokeWidth={2} aria-hidden="true" />
          <div className="min-w-0">
            <h3 className="text-body font-semibold text-orange-fg">{DISCLAIMER_HEADING}</h3>
            <p id="welcome-summary" className="mt-1 text-xs leading-relaxed text-primary select-text">{DISCLAIMER_SUMMARY}</p>
          </div>
        </div>
        <GroupedList>
          <DisclaimerPoints />
        </GroupedList>
        {onboarding && (
          <p className="px-1 text-caption text-secondary">
            {isLinux ? WELCOME_REVIEW_HINT_LINUX : WELCOME_REVIEW_HINT}
          </p>
        )}
      </div>

      <footer className="shrink-0 border-t border-separator bg-surface-subtle px-6 py-3.5">
        {onboarding ? (
          <>
            <label className={cn(
              "flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2 text-xs font-medium",
              acknowledged ? "border-accent/35 bg-selected-soft text-primary" : "border-outline bg-surface text-label hover:border-outline-strong",
            )}>
              <input
                ref={checkbox}
                type="checkbox"
                aria-describedby="welcome-confirmation-hint"
                className="size-4 shrink-0 cursor-pointer accent-[var(--accent)]"
                checked={acknowledged}
                onChange={(event) => {
                  setAcknowledged(event.target.checked);
                  setEscapeReminder(false);
                }}
              />
              {WELCOME_CHECKBOX_LABEL}
            </label>
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
              <span id="welcome-confirmation-hint" aria-live="polite" className={cn("text-caption", escapeReminder ? "text-orange-fg" : "text-secondary")}>
                {confirmationHint}
              </span>
              <Button id="welcome-accept" variant="primary" size="md" disabled={!acknowledged} onClick={handleAccept} className="ml-auto">
                {WELCOME_ACCEPT_BUTTON}
              </Button>
            </div>
          </>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-caption text-secondary">
              {isLinux ? WELCOME_REVIEW_FOOTER_LINUX : WELCOME_REVIEW_FOOTER}
            </span>
            <Button variant="primary" size="md" onClick={onClose} className="ml-auto">关闭</Button>
          </div>
        )}
      </footer>
    </dialog>
  );
}
