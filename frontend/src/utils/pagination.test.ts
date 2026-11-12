import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pageWindow } from "./pagination.ts";

describe("pageWindow", () => {
  it("handles an empty result", () => {
    const w = pageWindow(0, 25, 0);
    assert.deepEqual([w.from, w.to, w.page, w.pages, w.hasPrevious, w.hasNext], [0, 0, 1, 1, false, false]);
  });

  it("describes first, middle and last pages", () => {
    const first = pageWindow(80, 25, 0);
    assert.deepEqual([first.from, first.to, first.page, first.pages, first.hasPrevious, first.hasNext, first.nextOffset], [1, 25, 1, 4, false, true, 25]);
    const middle = pageWindow(80, 25, 25);
    assert.deepEqual([middle.from, middle.to, middle.page, middle.previousOffset, middle.nextOffset], [26, 50, 2, 0, 50]);
    const last = pageWindow(80, 25, 75);
    assert.deepEqual([last.from, last.to, last.page, last.hasNext, last.lastOffset], [76, 80, 4, false, 75]);
  });

  it("exact multiple has no empty trailing page", () => {
    const w = pageWindow(50, 25, 25);
    assert.deepEqual([w.page, w.pages, w.hasNext], [2, 2, false]);
  });

  it("clamps an offset past the end (rows deleted meanwhile)", () => {
    const w = pageWindow(10, 25, 500);
    assert.deepEqual([w.from, w.to, w.page, w.hasPrevious], [1, 10, 1, false]);
    const w2 = pageWindow(30, 25, 500);
    assert.deepEqual([w2.from, w2.to, w2.page, w2.hasPrevious, w2.previousOffset], [26, 30, 2, true, 0]);
  });

  it("tolerates bad input", () => {
    const w = pageWindow(-5, 0, -3);
    assert.deepEqual([w.from, w.to, w.pages], [0, 0, 1]);
  });
});
