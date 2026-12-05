import type { ReactNode } from "react";
import { cn } from "./cn";

export interface SegmentOption<T extends string> {
  value: T;
  label: ReactNode;
  /** Tooltip and accessible name, for icon-only segments. */
  title?: string;
}

interface SegmentedControlProps<T extends string> {
  options: Array<SegmentOption<T>>;
  value: T;
  onChange: (value: T) => void;
  /** Stretch to the container and share width equally. */
  fill?: boolean;
  disabled?: boolean;
  "aria-label"?: string;
}

/** NSSegmentedControl-style selector. */
export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  fill,
  disabled,
  "aria-label": ariaLabel,
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={cn("gap-0.5 rounded-md bg-seg-track p-0.5", fill ? "flex w-full" : "inline-flex")}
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
            disabled={disabled}
            onClick={() => onChange(opt.value)}
            className={cn(
              "flex h-5 items-center justify-center gap-1.5 rounded-[5px] px-2.5 text-xs font-medium whitespace-nowrap transition-colors duration-120",
              fill && "flex-1",
              active
                ? "bg-seg-thumb text-primary shadow-segment"
                : "text-secondary hover:bg-hover hover:text-primary active:bg-pressed"
            )}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}