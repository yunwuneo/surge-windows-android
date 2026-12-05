import { cn } from "./cn";

export type DotTone = "green" | "gray" | "teal" | "purple" | "red" | "orange" | "white";

const TONES: Record<DotTone, string> = {
  green: "bg-green",
  gray: "bg-tertiary",
  teal: "bg-teal",
  purple: "bg-purple",
  red: "bg-red",
  orange: "bg-orange",
  white: "bg-white/80",
};

/** Small solid status dot (6px). No glow, no pulse. */
export function StatusDot({ tone = "gray" }: { tone?: DotTone }) {
  return <span className={cn("inline-block size-1.5 shrink-0 rounded-full", TONES[tone])} />;
}
