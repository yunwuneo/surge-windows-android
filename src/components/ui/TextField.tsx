import type {
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from "react";
import { Search, X } from "lucide-react";
import { cn } from "./cn";

const FIELD =
  "rounded-md border border-outline bg-field text-primary placeholder:text-tertiary transition-colors duration-120 focus:border-accent";

interface TextFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "size"> {
  /** Leading glyph, e.g. a search icon. */
  icon?: ReactNode;
  /** Optional trailing control rendered inside the input's right edge (e.g. password visibility button). */
  trailing?: ReactNode;
  mono?: boolean;
  fieldSize?: "md" | "lg";
  /** Extra classes applied directly to the inner `<input>` element. */
  inputClassName?: string;
}

/** macOS text field: 28px, 6px radius, ActivityButtonBorder outline, 2px accent focus ring. `className` styles the wrapper (width etc.). */
export function TextField({
  icon,
  trailing,
  mono,
  fieldSize = "md",
  className,
  inputClassName,
  ...rest
}: TextFieldProps) {
  return (
    <div className={cn("relative", className)}>
      {icon && (
        <span className="pointer-events-none absolute inset-y-0 left-2 flex items-center text-tertiary">
          {icon}
        </span>
      )}
      <input
        type="text"
        className={cn(
          FIELD,
          "w-full max-md:text-[16px]",
          fieldSize === "lg" ? "h-11 md:h-9" : "h-7 max-md:h-10",
          icon ? "pl-7" : "pl-2 max-md:pl-3",
          trailing ? "pr-10" : "pr-2 max-md:pr-3",
          mono ? "font-mono text-xs" : "text-body",
          inputClassName
        )}
        {...rest}
      />
      {trailing && (
        <div className="absolute inset-y-0 right-1 flex items-center">
          {trailing}
        </div>
      )}
    </div>
  );
}

interface SearchFieldProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  title?: string;
  className?: string;
}

/** NSSearchField: rounded pill, magnifier, and a clear "x" while non-empty (Esc clears too). */
export function SearchField({ value, onChange, placeholder, title, className }: SearchFieldProps) {
  return (
    <div
      className={cn(
        "search-field relative flex h-6 max-md:h-10 items-center rounded-full border border-outline bg-field transition-colors duration-120",
        className
      )}
    >
      <Search className="pointer-events-none absolute left-2 max-md:left-3 size-3 max-md:size-3.5 text-tertiary" strokeWidth={2} />
      <input
        data-search-input
        type="text"
        role="searchbox"
        value={value}
        title={title}
        aria-label={placeholder}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape" && value) {
            e.stopPropagation();
            onChange("");
          }
        }}
        className="h-full w-full min-w-0 rounded-full bg-transparent pr-6 max-md:pr-9 pl-6.5 max-md:pl-8.5 text-xs max-md:text-[16px] text-primary outline-none placeholder:text-tertiary"
      />
      {value && (
        <button
          type="button"
          aria-label="清除搜索"
          onClick={() => onChange("")}
          className="absolute right-1.5 max-md:right-2.5 flex size-3.5 max-md:size-5 max-md:touch-target items-center justify-center rounded-full bg-tertiary text-white hover:bg-secondary"
        >
          <X className="size-2.5 max-md:size-3" strokeWidth={3} />
        </button>
      )}
    </div>
  );
}

/** Monospace editor surface with a hairline border. */
export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      spellCheck={false}
      className={cn(FIELD, "w-full resize-none p-3 font-mono text-xs max-md:text-[16px] leading-relaxed", className)}
      {...rest}
    />
  );
}

export function Select({ className = "w-full", size = "md", ...rest }: Omit<SelectHTMLAttributes<HTMLSelectElement>, "size"> & { size?: "sm" | "md" }) {
  return (
    <select className={cn(FIELD, "native-select pr-7 pl-2 max-md:h-10 max-md:text-[16px]", size === "sm" ? "h-6 text-xs" : "h-7 text-body", className)} {...rest} />
  );
}

/** Caption above (or beside) a form control. */
export function Field({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <label className="block min-w-0">
      <span className="mb-1 block text-xs text-secondary">{label}</span>
      {children}
    </label>
  );
}
