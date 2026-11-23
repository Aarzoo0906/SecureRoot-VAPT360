import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { INITIAL_SEARCH_NAV, handledKey, optionId, searchNavEffect, searchNavReducer, type SearchNavState } from "./searchNav.ts";

const key = (s: SearchNavState, k: string, count: number) => searchNavReducer(s, { type: "key", key: k, count });

describe("search combobox keyboard model", () => {
  it("ArrowDown opens and moves through options, wrapping", () => {
    let s = key(INITIAL_SEARCH_NAV, "ArrowDown", 3);
    assert.deepEqual(s, { open: true, active: 0 });
    s = key(s, "ArrowDown", 3);
    s = key(s, "ArrowDown", 3);
    assert.equal(s.active, 2);
    assert.equal(key(s, "ArrowDown", 3).active, 0);
  });
  it("ArrowUp wraps to the last option; Home/End jump", () => {
    const open = { open: true, active: 0 };
    assert.equal(key(open, "ArrowUp", 4).active, 3);
    assert.equal(key({ open: true, active: -1 }, "ArrowUp", 4).active, 3);
    assert.equal(key({ open: true, active: 2 }, "Home", 4).active, 0);
    assert.equal(key({ open: true, active: 0 }, "End", 4).active, 3);
  });
  it("no options: arrows open the list without an active option", () => {
    assert.deepEqual(key(INITIAL_SEARCH_NAV, "ArrowDown", 0), { open: true, active: -1 });
  });
  it("Escape and Tab close; typing and focus reopen with no active option", () => {
    assert.deepEqual(key({ open: true, active: 1 }, "Escape", 3), { open: false, active: -1 });
    assert.deepEqual(key({ open: true, active: 1 }, "Tab", 3), { open: false, active: -1 });
    assert.deepEqual(searchNavReducer({ open: false, active: -1 }, { type: "input" }), { open: true, active: -1 });
    assert.deepEqual(searchNavReducer({ open: true, active: 2 }, { type: "hover", index: 0 }), { open: true, active: 0 });
    assert.deepEqual(searchNavReducer({ open: true, active: 4 }, { type: "results", count: 2 }), { open: true, active: 1 });
  });
  it("effects: Enter chooses only a valid active option; Escape on a closed list clears", () => {
    assert.equal(searchNavEffect({ open: true, active: 1 }, "Enter", 3), "choose");
    assert.equal(searchNavEffect({ open: true, active: -1 }, "Enter", 3), "none");
    assert.equal(searchNavEffect({ open: true, active: 5 }, "Enter", 3), "none");
    assert.equal(searchNavEffect({ open: false, active: -1 }, "Escape", 0), "clear");
    assert.equal(searchNavEffect({ open: true, active: -1 }, "Escape", 0), "none");
  });
  it("prevents default only for keys it handles", () => {
    assert.equal(handledKey("ArrowDown", false), true);
    assert.equal(handledKey("Enter", false), false);
    assert.equal(handledKey("Home", true), true);
    assert.equal(handledKey("a", true), false);
    assert.equal(optionId("s1", 3), "s1-opt-3");
  });
});

describe("search and notifications markup", () => {
  const read = (p: string) => readFileSync(new URL(p, import.meta.url), "utf8");
  it("GlobalSearch is a combobox with listbox options and active descendant, visible on phones", () => {
    const src = read("../components/layout/GlobalSearch.tsx");
    for (const re of [/role="combobox"/, /role="listbox"/, /role="option"/, /aria-activedescendant=/, /aria-controls=/, /md:hidden/]) {
      assert.match(src, re);
    }
    assert.doesNotMatch(src, /<button[^>]*role="option"/);
  });
  it("NotificationsMenu moves focus in, returns it, closes on Escape and fits narrow screens", () => {
    const src = read("../components/layout/NotificationsMenu.tsx");
    assert.match(src, /heading\.current\?\.focus\(\)/);
    assert.match(src, /bell\.current\?\.focus\(\)/);
    assert.match(src, /"Escape"/);
    assert.match(src, /max-w-\[calc\(100vw-2rem\)\]/);
  });
});
