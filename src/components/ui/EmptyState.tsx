import type { ReactNode } from "react";

/** Centered, quiet placeholder for empty lists. */
export function EmptyState({ title, hint }: { title: ReactNode; hint?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 px-6 py-12 text-center">
      <div className="text-body text-secondary">{title}</div>
      {hint && <div className="text-xs text-tertiary">{hint}</div>}
    </div>
  );
}
