import { useId } from "react";

interface SparklineProps {
  values: number[];
  /** CSS colour, e.g. "var(--download)". */
  color: string;
  className?: string;
}

const W = 100;
const H = 28;
const PAD = 2;
/** Series that never exceed this are drawn against it, so idle noise doesn't fill the box. */
const MIN_SCALE = 16 * 1024;

/** Tiny area+line trend for an activity card. Idle series render as a quiet flat baseline. */
export function Sparkline({ values, color, className }: SparklineProps) {
  const gid = useId();
  const max = Math.max(MIN_SCALE, ...values);
  const idle = values.every((v) => v <= 0);
  const n = Math.max(2, values.length);

  const coords = values.map((v, i) => {
    const x = (i / (n - 1)) * W;
    const y = H - PAD - Math.min(1, v / max) * (H - PAD * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const line = coords.length ? `M ${coords.join(" L ")}` : "";
  const area = line ? `${line} L ${W},${H} L 0,${H} Z` : "";

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      className={className}
      aria-hidden="true"
      role="presentation"
    >
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" style={{ stopColor: color, stopOpacity: 0.28 }} />
          <stop offset="100%" style={{ stopColor: color, stopOpacity: 0 }} />
        </linearGradient>
      </defs>
      {idle || !line ? (
        <line
          x1={0}
          x2={W}
          y1={H - PAD}
          y2={H - PAD}
          style={{ stroke: "var(--separator)" }}
          strokeWidth={1}
          vectorEffect="non-scaling-stroke"
        />
      ) : (
        <>
          <path d={area} fill={`url(#${gid})`} />
          <path
            d={line}
            fill="none"
            style={{ stroke: color }}
            strokeWidth={1.25}
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        </>
      )}
    </svg>
  );
}