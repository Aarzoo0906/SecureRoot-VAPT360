/**
 * Runs with Node's built-in test runner (no extra dependency):
 *   npm test   →   node --test "src/**\/*.test.ts"
 * Node 22.18+ strips the types itself; the tsconfig already restricts the
 * source to erasable syntax.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { localDateString, parseLocalDate, riskAcceptanceUntil } from "./riskAcceptance.ts";

const pad = (n: number) => String(n).padStart(2, "0");
const ymd = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const addDays = (d: Date, n: number) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n, d.getHours(), d.getMinutes());

// A fixed "now": 11 Nov 2026 at 10:15 local time, whatever the machine's zone.
const NOW = new Date(2026, 10, 11, 10, 15, 0, 0);

const expectOk = (value: string, now: Date) => {
  const r = riskAcceptanceUntil(value, now);
  assert.equal(r.kind, "ok", `expected ok for ${value}, got ${JSON.stringify(r)}`);
  return r as Extract<ReturnType<typeof riskAcceptanceUntil>, { kind: "ok" }>;
};

describe("riskAcceptanceUntil", () => {
  it("accepts today and makes it end-of-day local, in the future", () => {
    const r = expectOk(ymd(NOW), NOW);
    assert.equal(r.endOfDayLocal.getHours(), 23);
    assert.equal(r.endOfDayLocal.getMinutes(), 59);
    assert.equal(r.endOfDayLocal.getSeconds(), 59);
    assert.equal(r.endOfDayLocal.getMilliseconds(), 999);
    assert.ok(r.endOfDayLocal.getTime() > NOW.getTime());
    assert.equal(new Date(r.iso).getTime(), r.endOfDayLocal.getTime()); // iso is the same instant
    assert.match(r.iso, /Z$/); // expressed in UTC for the API
  });

  it("today still works late in the evening (the India 05:30 UTC problem)", () => {
    const lateToday = new Date(2026, 10, 11, 23, 30, 0, 0);
    const r = expectOk(ymd(lateToday), lateToday);
    assert.ok(r.endOfDayLocal.getTime() > lateToday.getTime());
  });

  it("accepts tomorrow and far-future dates", () => {
    const tomorrow = expectOk(ymd(addDays(NOW, 1)), NOW);
    assert.equal(tomorrow.endOfDayLocal.getDate(), addDays(NOW, 1).getDate());
    const future = expectOk("2031-01-01", NOW);
    assert.equal(future.endOfDayLocal.getFullYear(), 2031);
    assert.equal(future.endOfDayLocal.getMonth(), 0);
    assert.equal(future.endOfDayLocal.getDate(), 1);
  });

  it("rejects yesterday: the end of that day has already passed", () => {
    const r = riskAcceptanceUntil(ymd(addDays(NOW, -1)), NOW);
    assert.equal(r.kind, "error");
  });

  it("date boundary: at 23:59:59.999 today is rejected, one ms earlier it is accepted", () => {
    const lastMs = new Date(2026, 10, 11, 23, 59, 59, 999);
    assert.equal(riskAcceptanceUntil("2026-11-11", lastMs).kind, "error");
    const beforeLastMs = new Date(2026, 10, 11, 23, 59, 59, 998);
    assert.equal(riskAcceptanceUntil("2026-11-11", beforeLastMs).kind, "ok");
    // Just after local midnight, yesterday is gone and today is fine.
    const justAfterMidnight = new Date(2026, 10, 12, 0, 0, 0, 1);
    assert.equal(riskAcceptanceUntil("2026-11-11", justAfterMidnight).kind, "error");
    assert.equal(riskAcceptanceUntil("2026-11-12", justAfterMidnight).kind, "ok");
  });

  it("treats an empty field as 'no expiry'", () => {
    assert.deepEqual(riskAcceptanceUntil("", NOW), { kind: "none" });
    assert.deepEqual(riskAcceptanceUntil("   ", NOW), { kind: "none" });
  });

  it("rejects malformed and impossible dates", () => {
    for (const bad of ["11/11/2026", "2026-13-01", "2026-02-30", "2026-11-1", "tomorrow", "2026-11-11T10:00", "2026-00-10"]) {
      assert.equal(riskAcceptanceUntil(bad, NOW).kind, "error", bad);
    }
  });

  it("never produces a past instant for any accepted input", () => {
    for (const offset of [0, 1, 2, 30, 365]) {
      const r = expectOk(ymd(addDays(NOW, offset)), NOW);
      assert.ok(new Date(r.iso).getTime() > NOW.getTime());
    }
  });
});

describe("helpers", () => {
  it("parseLocalDate validates the calendar", () => {
    assert.deepEqual(parseLocalDate("2026-11-11"), { year: 2026, month: 11, day: 11 });
    assert.deepEqual(parseLocalDate("2028-02-29"), { year: 2028, month: 2, day: 29 }); // leap day
    assert.equal(parseLocalDate("2026-02-29"), null);
    assert.equal(parseLocalDate(""), null);
  });

  it("localDateString formats the local calendar day", () => {
    assert.equal(localDateString(NOW), "2026-11-11");
    assert.equal(localDateString(new Date(2026, 0, 5)), "2026-01-05");
  });
});
