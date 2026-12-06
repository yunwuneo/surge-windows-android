import type { RefreshFeedback } from "../../lib/format";
import { X } from "lucide-react";
import { Button } from "./Button";
import { cn } from "./cn";
import { StatusDot } from "./StatusDot";

export function SyncStatusToast({
  feedback,
  fading,
  onView,
  onDismiss,
}: {
  feedback: RefreshFeedback;
  fading: boolean;
  onView?: () => void;
  onDismiss: () => void;
}) {
  return (
    <div
      className={cn(
        "pointer-events-auto flex max-w-sm items-center gap-2 rounded-lg border border-outline bg-panel-solid px-3 py-2 text-xs text-primary shadow-panel transition-opacity duration-200 motion-reduce:transition-none",
        fading && "opacity-0"
      )}
    >
      <StatusDot tone={feedback.tone} />
      <span role="status" className="min-w-0 flex-1 break-words tabular-nums">{feedback.message}</span>
      {onView && <Button variant="plain" onClick={onView}>查看</Button>}
      <Button
        variant="plain"
        square
        aria-label="关闭通知"
        icon={<X className="size-3.5" />}
        onClick={onDismiss}
      />
    </div>
  );
}
