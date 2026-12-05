import type { ReactNode } from "react";
import { cn } from "./cn";

interface SectionProps {
  title?: ReactNode;
  /** Right-aligned content on the title line (buttons, counts…). */
  action?: ReactNode;
  footer?: ReactNode;
  className?: string;
  children: ReactNode;
}

/** A titled block of a page, like a pane in macOS System Settings. */
export function Section({ title, action, footer, className, children }: SectionProps) {
  return (
    <section className={className}>
      {(title || action) && (
        <div className="mb-1.5 flex min-h-6 items-center justify-between gap-3 px-1">
          <h2 className="min-w-0 truncate text-xs font-medium text-secondary">{title}</h2>
          {action && <div className="flex shrink-0 items-center gap-2">{action}</div>}
        </div>
      )}
      {children}
      {footer && <p className="mt-1.5 px-1 text-caption text-tertiary">{footer}</p>}
    </section>
  );
}

/**
 * Activity-card surface: ActivityCardBackground fill + ActivityButtonBorder outline.
 * This is the single level above the panel — never nest a Card in a Card or GroupedList.
 */
export const CARD = "rounded-xl border border-outline bg-surface shadow-card";

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn(CARD, className)}>{children}</div>;
}

/** Rounded inset container with Separator lines between its rows. */
export function GroupedList({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={cn("divide-y divide-separator overflow-hidden", CARD, className)}>
      {children}
    </div>
  );
}

interface RowProps {
  icon?: ReactNode;
  label: ReactNode;
  sub?: ReactNode;
  trailing?: ReactNode;
}

/** One line of a GroupedList: leading icon, label (+ secondary line), trailing value. */
export function Row({ icon, label, sub, trailing }: RowProps) {
  return (
    <div className="flex min-h-9 items-center gap-3 px-3.5 py-1.5">
      {icon}
      <div className="min-w-0 flex-1">
        <div className="truncate text-body text-label" title={typeof label === "string" ? label : undefined}>
          {label}
        </div>
        {sub && (
          <div className="truncate text-xs text-secondary" title={typeof sub === "string" ? sub : undefined}>
            {sub}
          </div>
        )}
      </div>
      {trailing && (
        <div className="flex min-w-0 shrink-0 items-center gap-2 text-body text-secondary tabular-nums">
          {trailing}
        </div>
      )}
    </div>
  );
}