import { useId } from "react";

/** Monotone cubic Hermite interpolation, with control points bounded by each segment. */
export function monotonePath(points: Array<{ x: number; y: number }>): string {
  if (!points.length) return "";
  const slopes = points.slice(1).map((point, i) => (point.y - points[i].y) / (point.x - points[i].x));
  const tangent = (i: number) => {
    if (i === 0) return slopes[0];
    if (i === slopes.length) return slopes[i - 1];
    const [left, right] = [slopes[i - 1], slopes[i]];
    return left * right > 0 ? 2 * left * right / (left + right) : 0;
  };
  let path = `M ${points[0].x},${points[0].y}`;
  points.slice(1).forEach((end, i) => {
    const start = points[i];
    const dx = (end.x - start.x) / 3;
    const clamp = (y: number) => Math.max(Math.min(start.y, end.y), Math.min(Math.max(start.y, end.y), y));
    path += ` C ${start.x + dx},${clamp(start.y + tangent(i) * dx)} ${end.x - dx},${clamp(end.y - tangent(i + 1) * dx)} ${end.x},${end.y}`;
  });
  return path;
}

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
  const coords = values.map((v, i) => ({
    x: values.length < 2 ? W : i / (values.length - 1) * W,
    y: H - PAD - Math.max(0, Math.min(1, v / max)) * (H - PAD * 2),
  }));
  const line = monotonePath(coords);
  const area = line ? `${line} L ${W},${H - PAD} L ${coords[0].x},${H - PAD} Z` : "";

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
