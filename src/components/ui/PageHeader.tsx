import type { ReactNode } from "react";
import { cn } from "./cn";

interface PageHeaderProps {
  title: string;
  subtitle?: ReactNode;
  /** Right-aligned toolbar. */
  actions?: ReactNode;
}

/** Large title, quiet subtitle and a right-aligned toolbar. Compact on mobile where MobileTopBar holds the page title. */
export function PageHeader({ title, subtitle, actions }: PageHeaderProps) {
  return (
    <header
      className={cn(
        "shrink-0 flex-wrap items-center justify-between gap-x-4 gap-y-2.5 md:px-5 md:pt-5 md:pb-3.5 lg:px-7 lg:pt-6 lg:pb-4",
        actions ? "flex max-md:px-4 max-md:py-2" : "hidden md:flex"
      )}
    >
      <div className="hidden min-w-0 md:block">
        <h1 className="truncate text-title font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-0.5 truncate text-xs text-secondary">{subtitle}</p>}
      </div>
      {actions && (
        <div className="flex min-w-0 max-md:w-full flex-wrap items-center justify-end max-md:justify-start gap-2 md:ml-auto md:shrink-0">
          {actions}
        </div>
      )}
    </header>
  );
}
