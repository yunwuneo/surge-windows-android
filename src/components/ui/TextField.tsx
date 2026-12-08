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

interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  /** Leading glyph, e.g. a search icon. */
  icon?: ReactNode;
  mono?: boolean;
}

/** macOS text field: 28px, 6px radius, ActivityButtonBorder outline, 2px accent focus ring. `className` styles the wrapper (width etc.). */
export function TextField({ icon, mono, className, ...rest }: TextFieldProps) {
  return (
    <div className={cn("relative", className)}>
      {icon && (
        <span className="pointer-events-none absolute inset-y-0 left-2 flex items-center text-tertiary">
          {icon}
        </span>
      )}
      <input
        type="text"
        className={cn(FIELD, "h-7 w-full", icon ? "pr-2 pl-7" : "px-2", mono ? "font-mono text-xs" : "text-body")}
        {...rest}
      />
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
        "search-field relative flex h-6 items-center rounded-full border border-outline bg-field transition-colors duration-120",
        className
      )}
    >
      <Search className="pointer-events-none absolute left-2 size-3 text-tertiary" strokeWidth={2} />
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
        className="h-full w-full min-w-0 rounded-full bg-transparent pr-6 pl-6.5 text-xs text-primary outline-none placeholder:text-tertiary"
      />
      {value && (
        <button
          type="button"
          aria-label="清除搜索"
          onClick={() => onChange("")}
          className="absolute right-1.5 flex size-3.5 items-center justify-center rounded-full bg-tertiary text-white hover:bg-secondary"
        >
          <X className="size-2.5" strokeWidth={3} />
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
      className={cn(FIELD, "w-full resize-none p-3 font-mono text-xs leading-relaxed", className)}
      {...rest}
    />
  );
}

export function Select({ className = "w-full", size = "md", ...rest }: Omit<SelectHTMLAttributes<HTMLSelectElement>, "size"> & { size?: "sm" | "md" }) {
  return (
    <select className={cn(FIELD, "native-select pr-7 pl-2", size === "sm" ? "h-6 text-xs" : "h-7 text-body", className)} {...rest} />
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
