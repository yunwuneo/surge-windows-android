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
        <div className="mb-1.5 flex min-h-6 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 px-1 md:flex-nowrap">
          <h2 className="min-w-0 truncate text-xs font-medium text-secondary">{title}</h2>
          {action && <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{action}</div>}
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
  /** Wrap label and trailing control onto separate lines on `<768px` when trailing content is wide. */
  wrapOnMobile?: boolean;
  /** Force vertical label-over-trailing layout on `<768px` (ideal for fingerprints, topology IPs, segmented controls). */
  stackOnMobile?: boolean;
}

/** One line of a GroupedList: leading icon, label (+ secondary line), trailing value. */
export function Row({ icon, label, sub, trailing, wrapOnMobile, stackOnMobile }: RowProps) {
  const responsiveWrap = wrapOnMobile || stackOnMobile;
  return (
    <div
      className={cn(
        "flex min-h-9 max-md:min-h-11 items-center gap-x-3 gap-y-1.5 px-3.5 py-1.5",
        responsiveWrap && "max-md:flex-wrap max-md:py-2.5"
      )}
    >
      <div className={cn("flex min-w-0 flex-1 items-center gap-3", stackOnMobile && "max-md:basis-full")}>
        {icon}
        <div className="min-w-0 flex-1">
          <div
            className={cn(
              "text-body text-label",
              responsiveWrap ? "md:truncate max-md:break-words" : "truncate"
            )}
            title={typeof label === "string" ? label : undefined}
          >
            {label}
          </div>
          {sub && (
            <div
              className={cn(
                "text-xs text-secondary",
                responsiveWrap ? "md:truncate max-md:break-words" : "truncate"
              )}
              title={typeof sub === "string" ? sub : undefined}
            >
              {sub}
            </div>
          )}
        </div>
      </div>
      {trailing && (
        <div
          className={cn(
            "flex min-w-0 shrink-0 items-center gap-2 text-body text-secondary tabular-nums",
            stackOnMobile
              ? "max-md:w-full max-md:flex-wrap max-md:justify-start"
              : wrapOnMobile
                ? "max-md:max-w-full max-md:flex-wrap"
                : ""
          )}
        >
          {trailing}
        </div>
      )}
    </div>
  );
}