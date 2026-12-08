import type { ReactNode } from "react";
import { cn } from "./cn";

export type Tone = "gray" | "accent" | "green" | "orange" | "red" | "purple" | "teal" | "sky";

const TONES: Record<Tone, string> = {
  gray: "border-outline bg-control text-secondary",
  accent: "border-accent/20 bg-accent/10 text-accent-fg",
  green: "border-green/20 bg-green/10 text-green-fg",
  orange: "border-orange/20 bg-orange/10 text-orange-fg",
  red: "border-red/20 bg-red/10 text-red-fg",
  purple: "border-purple/20 bg-purple/10 text-purple-fg",
  teal: "border-teal/20 bg-teal/10 text-teal-fg",
  sky: "border-sky/20 bg-sky/10 text-sky-fg",
};

interface TagProps {
  tone?: Tone;
  mono?: boolean;
  /** Render for use on top of a solid accent selection. */
  onAccent?: boolean;
  title?: string;
  children: ReactNode;
}

export function Tag({ tone = "gray", mono, onAccent, title, children }: TagProps) {
  return (
    <span
      title={title}
      className={cn(
        "inline-block max-w-full truncate rounded-sm border px-1.5 align-middle text-caption leading-4 font-medium",
        onAccent ? "border-white/25 bg-white/20 text-white" : TONES[tone],
        mono ? "font-mono" : "font-sans"
      )}
    >
      {children}
    </span>
  );
}
