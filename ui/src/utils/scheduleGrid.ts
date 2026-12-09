export const WEEKLY_HOURS = 7 * 24;

export const WEEKDAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;

function normalizeSlot(slot: number): number {
  const mod = slot % WEEKLY_HOURS;
  return mod < 0 ? mod + WEEKLY_HOURS : mod;
}

function emptyWeekGrid(): boolean[] {
  return Array.from({ length: WEEKLY_HOURS }, () => false);
}

/**
 * Shifts a 168-hour Sunday-00:00-UTC schedule grid to local wall-clock slots using
 * `tzOffsetMinutes` (`Date.prototype.getTimezoneOffset()`, positive west of UTC).
 */
export function utcHourGridToLocal(
  utcGrid: boolean[],
  tzOffsetMinutes = new Date().getTimezoneOffset(),
): boolean[] {
  const out = emptyWeekGrid();
  const offsetHours = Math.round(tzOffsetMinutes / 60);
  for (let utcSlot = 0; utcSlot < WEEKLY_HOURS; utcSlot += 1) {
    if (!utcGrid[utcSlot]) continue;
    // local = utc - tzOffsetMinutes/60
    const localSlot = normalizeSlot(utcSlot - offsetHours);
    out[localSlot] = true;
  }
  return out;
}

/**
 * Shifts a 168-hour Sunday-00:00 local-time schedule grid back to UTC hours before
 * submitting to the backend `AltSpeedScheduler`.
 */
export function localHourGridToUtc(
  localGrid: boolean[],
  tzOffsetMinutes = new Date().getTimezoneOffset(),
): boolean[] {
  const out = emptyWeekGrid();
  const offsetHours = Math.round(tzOffsetMinutes / 60);
  for (let localSlot = 0; localSlot < WEEKLY_HOURS; localSlot += 1) {
    if (!localGrid[localSlot]) continue;
    // utc = local + tzOffsetMinutes/60
    const utcSlot = normalizeSlot(localSlot + offsetHours);
    out[utcSlot] = true;
  }
  return out;
}

export function buildEmptyGrid(): boolean[] {
  return emptyWeekGrid();
}

/**
 * Builds a daily 00:00..07:00 local-time Alt-Speed grid across all 7 days.
 */
export function buildNightlyGrid(): boolean[] {
  const out = emptyWeekGrid();
  for (let day = 0; day < 7; day += 1) {
    for (let hour = 0; hour < 7; hour += 1) {
      out[day * 24 + hour] = true;
    }
  }
  return out;
}

/**
 * Builds a Monday..Friday 09:00..17:00 local-time Alt-Speed grid.
 */
export function buildWorkdayGrid(): boolean[] {
  const out = emptyWeekGrid();
  for (let day = 1; day <= 5; day += 1) {
    for (let hour = 9; hour < 17; hour += 1) {
      out[day * 24 + hour] = true;
    }
  }
  return out;
}
