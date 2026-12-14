import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { Button } from "./Button";
import { cn } from "./cn";

interface BottomSheetProps {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  footer?: ReactNode;
  className?: string;
  children: ReactNode;
}

/** Accessible `<dialog>` bottom sheet on mobile (and compact modal on larger screens). */
export function BottomSheet({ open, title, subtitle, onClose, footer, className, children }: BottomSheetProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);

  useEffect(() => {
    const modal = dialogRef.current;
    if (!modal) return;
    if (open) {
      if (!modal.open) modal.showModal();
    } else if (modal.open) {
      modal.close();
    }
    return () => {
      if (modal.open) modal.close();
    };
  }, [open]);

  if (!open) return null;

  return (
    <dialog
      ref={dialogRef}
      aria-label={title}
      className={cn(
        "bottom-sheet-dialog sheet-enter fixed inset-x-0 bottom-0 top-auto m-0 max-h-[90dvh] w-full max-w-none overflow-hidden rounded-t-2xl border-t border-outline-strong bg-panel-solid text-primary shadow-overlay open:flex open:flex-col",
        "md:inset-0 md:m-auto md:max-h-[85dvh] md:w-[min(32rem,calc(100%-2rem))] md:rounded-panel md:border",
        className
      )}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onPointerDown={(event) => {
        const { left, top, right, bottom } = event.currentTarget.getBoundingClientRect();
        pressedBackdrop.current =
          event.target === event.currentTarget &&
          (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom);
      }}
      onClick={(event) => {
        if (pressedBackdrop.current && event.target === event.currentTarget) onClose();
        pressedBackdrop.current = false;
      }}
    >
      <div className="flex shrink-0 justify-center pt-2 pb-1 md:hidden" aria-hidden="true">
        <span className="h-1 w-9 rounded-full bg-outline-strong" />
      </div>
      <header className="flex shrink-0 items-center justify-between gap-3 border-b border-separator px-4 py-2.5 md:px-5 md:py-3">
        <div className="min-w-0">
          <h2 className="truncate text-body font-semibold text-primary">{title}</h2>
          {subtitle && <p className="truncate text-caption text-secondary">{subtitle}</p>}
        </div>
        <Button
          variant="plain"
          square
          aria-label={`关闭${title}`}
          onClick={onClose}
          className="min-h-11 min-w-11 md:min-h-7 md:min-w-7 shrink-0"
        >
          <X className="size-4" aria-hidden="true" />
        </Button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto px-4 py-3 md:px-5 md:py-4">
        {children}
      </div>
      {footer && (
        <footer className="shrink-0 border-t border-separator bg-surface-subtle px-4 pt-2.5 pb-[max(0.75rem,var(--safe-bottom))] md:px-5 md:py-3">
          {footer}
        </footer>
      )}
      {!footer && <div className="shrink-0 pb-[var(--safe-bottom)] md:hidden" />}
    </dialog>
  );
}
