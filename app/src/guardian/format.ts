// Formatting helpers. Byte quantities arrive as decimal strings that may exceed
// Number.MAX_SAFE_INTEGER, so every arithmetic step stays in BigInt.

const UNITS = ["bytes", "KB", "MB", "GB", "TB", "PB"] as const;

export function parseBytes(value: string): bigint {
  try {
    return BigInt(value);
  } catch {
    return 0n;
  }
}

/** Decimal (SI) byte formatting, matching macOS storage reporting. */
export function formatBytes(value: string | bigint, fractionDigits = 1): string {
  const bytes = typeof value === "bigint" ? value : parseBytes(value);
  const negative = bytes < 0n;
  let rest = negative ? -bytes : bytes;
  if (rest < 1000n) return `${negative ? "-" : ""}${rest} bytes`;

  let unit = 0;
  let remainder = 0n;
  while (rest >= 1000n && unit < UNITS.length - 1) {
    remainder = rest % 1000n;
    rest /= 1000n;
    unit += 1;
  }
  const whole = Number(rest) + Number(remainder) / 1000;
  return `${negative ? "-" : ""}${whole.toFixed(fractionDigits)} ${UNITS[unit]}`;
}

/** Exact GB string (decimal, 1000^3) for editable byte fields. */
export function bytesToGigabytes(value: string | bigint): string {
  const bytes = typeof value === "bigint" ? value : parseBytes(value);
  const giga = 1_000_000_000n;
  const whole = bytes / giga;
  const remainder = bytes % giga;
  if (remainder === 0n) return whole.toString();
  const fraction = remainder.toString().padStart(9, "0").replace(/0+$/, "");
  return `${whole}.${fraction}`;
}

/** Inverse of bytesToGigabytes; returns null when the text is not a valid amount. */
export function gigabytesToBytes(text: string): string | null {
  const trimmed = text.trim();
  if (!/^\d+(\.\d{1,9})?$/.test(trimmed)) return null;
  const [whole, fraction = ""] = trimmed.split(".");
  const scaled = fraction.padEnd(9, "0");
  return (BigInt(whole) * 1_000_000_000n + BigInt(scaled)).toString();
}

/**
 * Basis points are the stored and wire unit; the interface speaks percent.
 * Conversion is exact in both directions: percentages carry at most two
 * decimals, so the pair is lossless.
 */
export function basisPointsToPercent(basisPoints: number): string {
  const whole = Math.trunc(basisPoints / 100);
  const remainder = Math.abs(basisPoints % 100);
  if (remainder === 0) return String(whole);
  return `${whole}.${String(remainder).padStart(2, "0").replace(/0$/, "")}`;
}

/** Inverse of basisPointsToPercent; null when the text is not a valid share. */
export function percentToBasisPoints(text: string): number | null {
  const trimmed = text.trim();
  if (!/^\d+(\.\d{1,2})?$/.test(trimmed)) return null;
  const [whole, fraction = ""] = trimmed.split(".");
  const points = Number(whole) * 100 + Number(fraction.padEnd(2, "0"));
  return points > 10000 ? null : points;
}

export function formatBasisPoints(basisPoints: number): string {
  return `${(basisPoints / 100).toFixed(basisPoints % 100 === 0 ? 0 : 2)}%`;
}

/** Percentage of `part` within `total`, guarding division by zero. */
export function percentOf(part: string | bigint, total: string | bigint): number | null {
  const partValue = typeof part === "bigint" ? part : parseBytes(part);
  const totalValue = typeof total === "bigint" ? total : parseBytes(total);
  if (totalValue <= 0n) return null;
  return Number((partValue * 10000n) / totalValue) / 100;
}

export function formatClock(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "unknown time";
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
}

export function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "unknown time";
  return date.toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function formatDuration(ms: number): string {
  const seconds = Math.round(Math.abs(ms) / 1000);
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h`;
  return `${Math.round(hours / 24)} days`;
}

export function ageMs(iso: string, now: number): number | null {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return now - date.getTime();
}

/** "4 minutes ago" style phrasing used for evidence freshness. */
export function formatAge(iso: string, now: number): string {
  const age = ageMs(iso, now);
  if (age === null) return "unknown";
  if (age < 45_000) return "just now";
  return `${formatDuration(age)} ago`;
}
