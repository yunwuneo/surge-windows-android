import { cn } from "./cn";

interface SwitchProps {
  checked: boolean;
  onChange: () => void;
  disabled?: boolean;
  label?: string;
}

export function Switch({ checked, onChange, disabled, label }: SwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={onChange}
      className={cn(
        "relative h-4 w-7 shrink-0 rounded-full transition-colors duration-[160ms] after:absolute after:-inset-1.5 max-md:after:-inset-x-2.5 max-md:after:-inset-y-3.5 after:content-['']",
        checked ? "bg-accent" : "bg-switch-off"
      )}
    >
      <span
        className={cn(
          "absolute top-0.5 left-0.5 size-3 rounded-full bg-white shadow-[0_0.5px_1.5px_rgba(0,0,0,0.35)] transition-transform duration-[160ms] forced-colors:bg-[ButtonText] forced-colors:[forced-color-adjust:none]",
          checked && "translate-x-3"
        )}
      />
    </button>
  );
}
