import { cn } from "./cn";

type MetricSize = "lg" | "md" | "sm";

const VALUE: Record<MetricSize, string> = {
  lg: "text-metric max-md:text-metric-md",
  md: "text-metric-md",
  sm: "text-body",
};

interface MetricProps {
  value: string;
  /** Small secondary unit shown beside the number ("MB/s"). */
  unit?: string;
  size?: MetricSize;
  className?: string;
  /** Extra classes applied directly to the numeric value span (e.g. responsive font scale). */
  valueClassName?: string;
}

/**
 * Surge's "traffic unit view": a big tabular number in the display face with a small, quiet unit.
 * Feed it `splitSpeed()` / `splitBytes()` from `lib/units`.
 */
export function Metric({ value, unit, size = "lg", className, valueClassName }: MetricProps) {
  return (
    <span className={cn("inline-flex max-w-full min-w-0 items-baseline gap-1 whitespace-nowrap tabular-nums", className)}>
      <span className={cn("min-w-0 truncate font-display font-semibold tracking-tight text-primary", VALUE[size], valueClassName)}>
        {value}
      </span>
      {unit && (
        <span className={cn("shrink-0 font-medium text-secondary", size === "sm" ? "text-caption" : "text-xs")}>{unit}</span>
      )}
    </span>
  );
}