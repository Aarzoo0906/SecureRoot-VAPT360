import { describe, it } from "node:test";
import assert from "node:assert/strict";

import type { IntelligenceStatus } from "../services/sbomVulnerabilities.ts";
import { intelligenceEmpty, intelligenceRows } from "./intelligenceStatus.ts";

const source = (active: number, last: string | null = null) => ({ active, withdrawn: 0, rejected: 0, last_import_at: last });

const empty: IntelligenceStatus = {
  osv: source(0), nvd: source(0), total_active: 0, sufficient_for_analysis: false, live_synchronisation: false,
  kev: { active: 0, removed: 0, latest_date_added: null, catalog_version: null, last_import_at: null },
  epss: { scores: 0, score_date: null, model_version: null, last_import_at: null }, latest_runs: {},
};

describe("intelligenceRows", () => {
  it("lists the four sources in a fixed order with their counts", () => {
    const rows = intelligenceRows({
      ...empty, osv: source(12, "2026-12-10T10:00:00Z"), nvd: source(3),
      kev: { active: 7, removed: 1, latest_date_added: "2026-12-09", catalog_version: "2026.12.09", last_import_at: "2026-12-10T09:00:00Z" },
      epss: { scores: 5, score_date: "2026-12-09", model_version: "v2025.03.14", last_import_at: "2026-12-10T09:30:00Z" },
    });
    assert.deepEqual(rows.map((r) => [r.key, r.count]), [["osv", 12], ["nvd", 3], ["kev", 7], ["epss", 5]]);
    assert.equal(rows[0].lastImportAt, "2026-12-10T10:00:00Z");
    assert.equal(rows[2].sourceDate, "catalogue 2026.12.09");
    assert.equal(rows[3].sourceDate, "scores of 2026-12-09 (v2025.03.14)");
    assert.ok(rows.every((r) => !r.unavailable && r.latestRunProblem === null));
  });

  it("never invents a date: missing source dates stay null", () => {
    const rows = intelligenceRows(empty);
    assert.ok(rows.every((r) => r.sourceDate === null && r.lastImportAt === null));
  });

  it("falls back to the latest KEV entry date when no catalogue version was stated", () => {
    const rows = intelligenceRows({ ...empty, kev: { ...empty.kev!, active: 1, latest_date_added: "2026-11-30" } });
    assert.equal(rows[2].sourceDate, "latest entry 2026-11-30");
  });

  it("flags a failed or running latest import even when an earlier one completed", () => {
    const run = (status: string) => ({ status, started_at: "2026-12-10T08:00:00Z", finished_at: null, records_seen: 10,
                                       inserted: 0, updated: 0, unchanged: 0, rejected: 2 });
    const rows = intelligenceRows({ ...empty, osv: source(4, "2026-12-09T08:00:00Z"),
                                    latest_runs: { osv: run("failed"), nvd: run("running"), kev: run("completed") } });
    assert.equal(rows[0].latestRunProblem, "failed");
    assert.equal(rows[0].lastImportAt, "2026-12-09T08:00:00Z");
    assert.equal(rows[1].latestRunProblem, "running");
    assert.equal(rows[2].latestRunProblem, null);
  });

  it("marks KEV and EPSS unavailable on an older server instead of showing zero", () => {
    const old = { ...empty };
    delete old.kev;
    delete old.epss;
    delete old.latest_runs;
    const rows = intelligenceRows(old);
    assert.equal(rows[2].unavailable, true);
    assert.equal(rows[2].count, null);
    assert.equal(rows[3].unavailable, true);
    assert.equal(rows[0].unavailable, false);
  });
});

describe("intelligenceEmpty", () => {
  it("is true only when no source holds a record", () => {
    assert.equal(intelligenceEmpty(empty), true);
    assert.equal(intelligenceEmpty({ ...empty, epss: { ...empty.epss!, scores: 1 } }), false);
    assert.equal(intelligenceEmpty({ ...empty, osv: source(1) }), false);
  });
});
