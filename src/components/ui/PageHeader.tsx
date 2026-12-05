import type { ReactNode } from "react";

interface PageHeaderProps {
  title: string;
  subtitle?: ReactNode;
  /** Right-aligned toolbar. */
  actions?: ReactNode;
}

/** Large title, quiet subtitle and a right-aligned toolbar. */
export function PageHeader({ title, subtitle, actions }: PageHeaderProps) {
  return (
    <header className="flex shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-2.5 px-7 pt-6 pb-4">
      <div className="min-w-0">
        <h1 className="truncate text-title font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-0.5 truncate text-xs text-secondary">{subtitle}</p>}
      </div>
      {actions && <div className="ml-auto flex shrink-0 flex-wrap items-center justify-end gap-2">{actions}</div>}
    </header>
  );
}
