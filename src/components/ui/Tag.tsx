import type { ReactNode } from "react";
import { cn } from "./cn";

export type Tone = "gray" | "accent" | "green" | "orange" | "red" | "purple" | "teal";

const TONES: Record<Tone, string> = {
  gray: "bg-control text-secondary",
  accent: "bg-accent/12 text-accent",
  green: "bg-green/12 text-green",
  orange: "bg-orange/12 text-orange",
  red: "bg-red/12 text-red",
  purple: "bg-purple/12 text-purple",
  teal: "bg-teal/12 text-teal",
};

interface TagProps {
  tone?: Tone;
  mono?: boolean;
  /** Render for use on top of a solid accent selection. */
  onAccent?: boolean;
  title?: string;
  children: ReactNode;
}

/** Small tinted label: tinted text on a 12% tinted background, 4px radius, no border. */
export function Tag({ tone = "gray", mono, onAccent, title, children }: TagProps) {
  return (
    <span
      title={title}
      className={cn(
        "inline-block max-w-full truncate rounded-sm px-1.5 align-middle text-caption leading-[18px] font-medium",
        onAccent ? "bg-white/20 text-white" : TONES[tone],
        mono ? "font-mono" : "font-sans"
      )}
    >
      {children}
    </span>
  );
}
