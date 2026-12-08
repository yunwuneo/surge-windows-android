import { Cpu, FileCode2, Scale, ShieldAlert, Unlink } from "lucide-react";
import { DISCLAIMER_POINTS } from "../lib/disclaimer";
import { cn } from "./ui";

const POINT_ICONS = {
  independence: Unlink,
  implementation: Cpu,
  compatibility: FileCode2,
  trademarks: ShieldAlert,
  license: Scale,
};

export function DisclaimerPoints({ compact = false }: { compact?: boolean }) {
  return (
    <ul role="list" className="divide-y divide-separator">
      {DISCLAIMER_POINTS.map(({ id, title, description }) => {
        const Icon = POINT_ICONS[id];
        return (
          <li key={id} className={cn("flex items-start gap-2.5 px-3.5", compact ? "py-1.5" : "py-2")}>
            <span className="grid size-6 shrink-0 place-items-center rounded-md bg-surface-subtle text-secondary">
              <Icon className="size-3.5" aria-hidden="true" />
            </span>
            <div className="min-w-0 select-text">
              <p className={cn("font-semibold text-primary", compact ? "text-xs" : "text-body")}>{title}</p>
              <p className="text-xs leading-relaxed text-secondary">
                {description.map((part, index) => {
                  if (typeof part === "string") return part;
                  if ("code" in part) {
                    return <code key={`${index}-${part.code}`} className="rounded-sm bg-control px-1 py-px font-mono text-caption text-primary">{part.code}</code>;
                  }
                  return <strong key={`${index}-${part.emphasis}`} className="font-semibold text-primary">{part.emphasis}</strong>;
                })}
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
