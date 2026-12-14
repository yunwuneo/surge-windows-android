import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cn } from "./cn";

type Variant = "primary" | "secondary" | "plain" | "destructive";
type Size = "sm" | "md" | "lg";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  icon?: ReactNode;
  block?: boolean;
  pill?: boolean;
  active?: boolean;
  /** Icon-only button: fixed square width, no horizontal padding. */
  square?: boolean;
}

/*
 * Hover / pressed use the SGMButtonHovered / SGMButtonHighlighted overlays (10% / 15%).
 * Primary keeps the native system accent, with white text.
 */
const VARIANTS: Record<Variant, string> = {
  primary: "bg-accent text-white hover:bg-accent/85 active:bg-accent/70",
  secondary: "border border-outline bg-control text-primary hover:border-outline-strong hover:bg-hover active:bg-pressed",
  plain: "text-secondary hover:bg-hover hover:text-primary active:bg-pressed",
  destructive: "bg-red/10 text-red-fg hover:bg-red/18 active:bg-red/25",
};

const SIZES: Record<Size, { base: string; padded: string; square: string }> = {
  sm: { base: "h-6 max-md:min-h-9 max-md:touch-target text-xs", padded: "px-2.5 max-md:px-3", square: "w-6 max-md:w-9" },
  md: { base: "h-7 max-md:min-h-10 max-md:touch-target text-body", padded: "px-3 max-md:px-3.5", square: "w-7 max-md:w-10" },
  lg: { base: "min-h-11 text-body", padded: "px-4 py-2", square: "h-11 w-11" },
};

/** macOS-style push button: 24 / 28px tall, 6px radius. */
export function Button({
  variant = "secondary",
  size = "sm",
  icon,
  block,
  pill,
  active,
  square,
  className,
  type = "button",
  children,
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 font-medium whitespace-nowrap transition-colors duration-120",
        pill ? "rounded-full" : "rounded-md",
        active && variant === "secondary"
          ? "border border-accent/30 bg-selected-soft text-accent-fg hover:border-accent/60 active:border-accent"
          : VARIANTS[variant],
        SIZES[size].base,
        square ? SIZES[size].square : SIZES[size].padded,
        block && "w-full",
        className
      )}
      {...rest}
    >
      {icon}
      {children}
    </button>
  );
}
