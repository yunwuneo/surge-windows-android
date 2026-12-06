import type { ReactNode } from "react";
import { X } from "lucide-react";
import { cn } from "./cn";

type BannerTone = "red" | "orange" | "green" | "gray";

const TONES: Record<BannerTone, string> = {
  red: "bg-red/10 text-red",
  orange: "bg-orange/10 text-orange",
  green: "bg-green/10 text-green",
  gray: "bg-control text-secondary",
};

interface BannerProps {
  tone?: BannerTone;
  icon?: ReactNode;
  onDismiss?: () => void;
  className?: string;
  children: ReactNode;
}

/** Quiet inline bar: tinted text on a 10% tinted background. */
export function Banner({ tone = "red", icon, onDismiss, className, children }: BannerProps) {
  return (
    <div
      className={cn(
        "flex items-start gap-2 rounded-lg px-3 py-2 text-xs",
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
          className="mt-px shrink-0 rounded-sm opacity-70 transition-colors duration-120 hover:opacity-100"
        >
          <X className="size-3.5" />
        </button>
      )}
    </div>
  );
}
