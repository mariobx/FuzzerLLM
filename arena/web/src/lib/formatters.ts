// Wave G M538: Signed-Zero KPI & Telemetry Sanitizer
// Pure TypeScript: zero hardcoded hex, zero unsafe HTML, strict mode.

/**
 * Return a guaranteed positive zero (never -0) for non-finite or
 * sub-epsilon values. Non-finite inputs are returned unchanged.
 */
export function sanitizeZero(value: number, epsilon = 1e-9): number {
  if (!Number.isFinite(value)) {
    return value;
  }
  if (Object.is(value, -0) || Math.abs(value) < epsilon) {
    return 0;
  }
  return value;
}

function isUsable(value: number | null | undefined): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/** Format a number, replacing -0 with 0 and trimming trailing zeros. */
export function formatNumber(
  value: number | null | undefined,
  maxFractionDigits = 1,
): string {
  if (!isUsable(value)) {
    return "n/a";
  }
  const rounded = Math.round(sanitizeZero(value) * 10 ** maxFractionDigits);
  const clean = Math.abs(rounded) === 0 ? 0 : rounded / 10 ** maxFractionDigits;
  return clean.toLocaleString("en-US", { maximumFractionDigits: maxFractionDigits });
}

/** Format an integer, stripping -0 before rendering. */
export function formatInteger(value: number | null | undefined): string {
  if (!isUsable(value)) {
    return "n/a";
  }
  const rounded = Math.round(value);
  return (Math.abs(rounded) === 0 ? 0 : rounded).toLocaleString("en-US", {
    maximumFractionDigits: 0,
  });
}

/** Format a percentage, clamping -0 away before suffixing. */
export function formatPercent(
  value: number | null | undefined,
  digits = 1,
): string {
  if (!isUsable(value)) {
    return "n/a";
  }
  const clean = sanitizeZero(value);
  return `${clean.toFixed(digits)}%`;
}

/** Format byte counts using binary (KiB/MiB/GiB) units with no -0. */
export function formatBytes(value: number | null | undefined): string {
  if (!isUsable(value)) {
    return "n/a";
  }
  const clean = sanitizeZero(value);
  const sign = clean < 0 ? "-" : "";
  const magnitude = Math.abs(clean);
  const units = ["B", "KiB", "MiB", "GiB"];
  let index = 0;
  while (magnitude >= 1024 && index < units.length - 1) {
    value = value / 1024;
    index += 1;
  }
  const scaled = Math.abs(value) < 1024 ? value.toFixed(0) : value.toFixed(1);
  return `${sign}${scaled} ${units[index]}`;
}