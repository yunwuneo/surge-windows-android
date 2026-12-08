import type { ReactNode } from "react";
import { cn } from "./cn";

export interface SegmentOption<T extends string> {
  value: T;
  label: ReactNode;
  /** Tooltip and accessible name, for icon-only segments. */
  title?: string;
  dotColor?: string;
  badge?: ReactNode;
}

interface SegmentedControlProps<T extends string> {
  options: Array<SegmentOption<T>>;
  value: T;
  onChange: (value: T) => void;
  /** Stretch to the container and share width equally. */
  fill?: boolean;
  size?: "sm" | "md";
  disabled?: boolean;
  "aria-label"?: string;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  fill,
  size = "md",
  disabled,
  "aria-label": ariaLabel,
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={cn("gap-0.5 rounded-md bg-seg-track p-0.5", fill ? "flex w-full" : "inline-flex")}
      onKeyDown={(event) => {
        const step = ["ArrowRight", "ArrowDown"].includes(event.key) ? 1
          : ["ArrowLeft", "ArrowUp"].includes(event.key) ? -1 : 0;
        if (disabled || !step || !options.length) return;
        event.preventDefault();
        const buttons = event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="radio"]');
        const index = Array.from(buttons).indexOf(event.target as HTMLButtonElement);
        const next = (index + step + options.length) % options.length;
        buttons[next]?.focus();
        onChange(options[next].value);
      }}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={opt.title}
            title={opt.title}
            tabIndex={active || (!options.some((option) => option.value === value) && opt === options[0]) ? 0 : -1}
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            className={cn(
              "flex items-center justify-center gap-1.5 rounded-[5px] text-xs font-medium whitespace-nowrap transition-[background-color,color,box-shadow] duration-[160ms]",
              size === "sm" ? "h-[22px] px-2" : "h-6 px-2.5",
              fill && "flex-1",
              active
                ? "bg-seg-thumb text-primary shadow-segment"
                : "text-secondary hover:bg-hover hover:text-primary active:bg-pressed"
            )}
          >
            {opt.dotColor && active && (
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full" style={{ backgroundColor: opt.dotColor }} />
            )}
            {opt.label}
            {opt.badge != null && <span className="text-caption tabular-nums">{opt.badge}</span>}
          </button>
        );
      })}
    </div>
  );
}
