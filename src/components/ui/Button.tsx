import type { ButtonHTMLAttributes, ReactNode } from "react";
import { cn } from "./cn";

type Variant = "primary" | "secondary" | "plain" | "destructive";
type Size = "sm" | "md";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  icon?: ReactNode;
  block?: boolean;
  /** Icon-only button: fixed square width, no horizontal padding. */
  square?: boolean;
}

/*
 * Hover / pressed use the SGMButtonHovered / SGMButtonHighlighted overlays (10% / 15%).
 * Primary keeps the native system accent, with white text.
 */
const VARIANTS: Record<Variant, string> = {
  primary: "bg-accent text-white hover:bg-accent/85 active:bg-accent/70",
  secondary: "border border-outline bg-control text-primary hover:bg-hover active:bg-pressed",
  plain: "text-secondary hover:bg-hover hover:text-primary active:bg-pressed",
  destructive: "bg-red/10 text-red hover:bg-red/18 active:bg-red/25",
};

const SIZES: Record<Size, { base: string; padded: string; square: string }> = {
  sm: { base: "h-6 text-xs", padded: "px-2.5", square: "w-6" },
  md: { base: "h-7 text-body", padded: "px-3", square: "w-7" },
};

/** macOS-style push button: 24 / 28px tall, 6px radius. */
export function Button({
  variant = "secondary",
  size = "sm",
  icon,
  block,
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
        "inline-flex items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors duration-120",
        VARIANTS[variant],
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