import type { ReactNode } from "react";
import { X } from "lucide-react";
import { cn } from "./cn";

type BannerTone = "red" | "orange" | "green" | "gray";

const TONES: Record<BannerTone, string> = {
  red: "border-red/20 bg-red/10 text-red-fg",
  orange: "border-orange/20 bg-orange/10 text-orange-fg",
  green: "border-green/20 bg-green/10 text-green-fg",
  gray: "border-outline bg-control text-secondary",
};

interface BannerProps {
  tone?: BannerTone;
  icon?: ReactNode;
  onDismiss?: () => void;
  className?: string;
  children: ReactNode;
}

export function Banner({ tone = "red", icon, onDismiss, className, children }: BannerProps) {
  return (
    <div
      className={cn(
        "flex items-start gap-2 rounded-lg border px-3 py-2 text-xs",
        TONES[tone],
        className
      )}
    >
      {icon && <span className="mt-px shrink-0">{icon}</span>}
      <div className="min-w-0 flex-1 select-text">{children}</div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="关闭"
          className="-my-1 -mr-1 flex size-6 max-md:size-9 max-md:touch-target shrink-0 items-center justify-center rounded-md opacity-85 transition-colors duration-120 hover:bg-current/10 hover:opacity-100"
        >
          <X className="size-3.5" />
        </button>
      )}
    </div>
  );
}
