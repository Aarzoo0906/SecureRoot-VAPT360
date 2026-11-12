/**
 * Risk-acceptance expiry: from the date an analyst picks to the instant the
 * backend stores.
 *
 * Timezone strategy (explicit): the analyst chooses a calendar day in their
 * own local time, and the acceptance lasts until the END of that day
 * (23:59:59.999 local). That instant is then expressed in UTC for the API.
 *
 * Why not `new Date("2026-11-11")`: a date-only string is parsed as UTC
 * midnight, which for an analyst in India (UTC+5:30) is 05:30 the same
 * morning — already in the past for most of the working day, so the backend
 * rightly rejected "today" with "must be in the future". End-of-day local is
 * the meaning the analyst expects and is always in the future for today.
 *
 * The backend still validates (timezone-aware, strictly in the future); this
 * only removes the client-side ambiguity and gives a message before a round
 * trip.
 */

const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;

export type RiskAcceptanceUntil =
  | { kind: "none" }
  | { kind: "ok"; iso: string; endOfDayLocal: Date }
  | { kind: "error"; message: string };

/** Calendar day of `now` in local time, as YYYY-MM-DD. */
export const localDateString = (now: Date = new Date()): string => {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
};

/** Parse a YYYY-MM-DD value from `<input type="date">` into a local calendar date, or null. */
export const parseLocalDate = (value: string): { year: number; month: number; day: number } | null => {
  const match = DATE_ONLY.exec(value.trim());
  if (!match) return null;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  // Reject 2026-02-30 and friends: Date would roll them over silently.
  const probe = new Date(year, month - 1, day);
  if (probe.getFullYear() !== year || probe.getMonth() !== month - 1 || probe.getDate() !== day) return null;
  return { year, month, day };
};

/**
 * Convert the date-input value to what the API expects.
 *
 * - empty → `{kind: "none"}` (the field is optional);
 * - malformed or impossible date → error;
 * - a day before today (local) → error, because its end has passed;
 * - today or later → ISO-8601 UTC instant of 23:59:59.999 local on that day.
 */
export function riskAcceptanceUntil(value: string, now: Date = new Date()): RiskAcceptanceUntil {
  if (!value.trim()) return { kind: "none" };
  const parsed = parseLocalDate(value);
  if (!parsed) return { kind: "error", message: "Enter the expiry as a valid date (YYYY-MM-DD)." };
  const endOfDayLocal = new Date(parsed.year, parsed.month - 1, parsed.day, 23, 59, 59, 999);
  if (endOfDayLocal.getTime() <= now.getTime()) {
    return { kind: "error", message: "The acceptance expiry must be today or a later date." };
  }
  return { kind: "ok", iso: endOfDayLocal.toISOString(), endOfDayLocal };
}
