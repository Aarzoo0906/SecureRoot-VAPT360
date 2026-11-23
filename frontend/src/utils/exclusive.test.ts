import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runExclusive } from "./exclusive.ts";

describe("runExclusive (duplicate submission prevention)", () => {
  it("drops a second call issued while the first is still in flight (double-click)", async () => {
    const lock = { current: false };
    let runs = 0;
    let release!: () => void;
    const first = runExclusive(lock, async () => { runs++; await new Promise<void>((r) => { release = r; }); });
    const second = runExclusive(lock, async () => { runs++; });
    release();
    assert.deepEqual(await Promise.all([first, second]), [true, false]);
    assert.equal(runs, 1);
    assert.equal(lock.current, false);
  });
  it("releases the lock after failure so a retry can run", async () => {
    const lock = { current: false };
    await assert.rejects(runExclusive(lock, async () => { throw new Error("409"); }));
    assert.equal(lock.current, false);
    assert.equal(await runExclusive(lock, async () => {}), true);
  });
});
