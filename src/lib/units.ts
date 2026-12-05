import { formatBytes, formatSpeed } from "./format";

/** A formatted quantity split into its number and its unit ("2.30" + "MB/s"). */
export interface ValueUnit {
  value: string;
  unit: string;
}

/** Splits `"2.30 MB/s"` at the first space. Text without a space has an empty unit. */
export function splitValueUnit(text: string): ValueUnit {
  const i = text.indexOf(" ");
  return i < 0 ? { value: text, unit: "" } : { value: text.slice(0, i), unit: text.slice(i + 1) };
}

export function splitSpeed(bytesPerSec: number): ValueUnit {
  return splitValueUnit(formatSpeed(bytesPerSec));
}

export function splitBytes(bytes: number): ValueUnit {
  return splitValueUnit(formatBytes(bytes));
}
