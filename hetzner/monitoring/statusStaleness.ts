/** See statusStaleness.comments.md, block 1. */

/** The state a component shows on the page. UNKNOWN means "no current data", never "healthy". */
export type ComponentState = 'UP' | 'DOWN' | 'UNKNOWN';

/** See statusStaleness.comments.md, block 2. */
export function componentStatus(
  lastReportAt: number | null,
  now: number,
  maxAgeSeconds: number,
  lastProbeOk: boolean
): ComponentState {
  if (!Number.isFinite(maxAgeSeconds) || !(maxAgeSeconds > 0)) {
    throw new RangeError(`maxAgeSeconds must be finite and positive, got ${maxAgeSeconds}`);
  }
  if (lastReportAt === null) return 'UNKNOWN';
  // Number.isFinite, not the stale comparison below: NaN fails every comparison,
  // so a NaN timestamp would otherwise read as fresh.
  if (!Number.isFinite(lastReportAt) || !Number.isFinite(now)) return 'UNKNOWN';
  const age = now - lastReportAt;
  if (age < 0 || age > maxAgeSeconds) return 'UNKNOWN';
  return lastProbeOk ? 'UP' : 'DOWN';
}
