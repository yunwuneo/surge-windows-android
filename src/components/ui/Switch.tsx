import { cn } from "./cn";

interface SwitchProps {
  checked: boolean;
  onChange: () => void;
  disabled?: boolean;
  label?: string;
}

/** macOS-style mini switch (26×15). */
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
        "relative h-[15px] w-[26px] shrink-0 rounded-full transition-colors duration-150",
        checked ? "bg-accent" : "bg-switch-off"
      )}
    >
      <span
        className={cn(
          "absolute top-[2px] left-[2px] size-[11px] rounded-full bg-white shadow-[0_0.5px_1.5px_rgba(0,0,0,0.35)] transition-transform duration-150",
          checked && "translate-x-[11px]"
        )}
      />
    </button>
  );
}
