import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  groupListId,
  groupTitleForPage,
  isSingleItemGroup,
  openGroupOfPage,
  parseCollapsed,
  parseOpenGroups,
  resolveOpenGroups,
  serializeOpenGroups,
  toggleGroup,
} from "./sidebarState.ts";

const groups = [
  { title: "Overview", items: [{ key: "dashboard" }] },
  { title: "Vulnerability Management", items: [{ key: "vulnerabilities" }, { key: "sbom-vulnerabilities" }, { key: "sbom-vex" }] },
  { title: "Software Supply Chain", items: [{ key: "sbom-overview" }, { key: "sbom-documents" }, { key: "sbom-inventory" }] },
  { title: "Container Security", items: [{ key: "container-images" }, { key: "container-registries" }] },
];

describe("sidebar group state", () => {
  it("finds the group of a page; pages outside the sidebar have none", () => {
    assert.equal(groupTitleForPage(groups, "sbom-vex"), "Vulnerability Management");
    assert.equal(groupTitleForPage(groups, "sbom-inventory"), "Software Supply Chain");
    assert.equal(groupTitleForPage(groups, "login"), undefined);
  });

  it("single-item groups render as plain links", () => {
    assert.equal(isSingleItemGroup(groups[0]), true);
    assert.equal(isSingleItemGroup(groups[1]), false);
  });

  it("compact default: with no saved choice only the current page's group is open", () => {
    assert.deepEqual([...resolveOpenGroups(groups, "sbom-documents", null)], ["Software Supply Chain"]);
    assert.deepEqual([...resolveOpenGroups(groups, "login", null)], []);
  });

  it("a saved choice is kept, unknown titles are dropped, and the current page's group is added", () => {
    const open = resolveOpenGroups(groups, "container-images", ["Vulnerability Management", "Removed Group"]);
    assert.deepEqual([...open].sort(), ["Container Security", "Vulnerability Management"]);
  });

  it("toggling opens and closes any group, including the active one", () => {
    let open = toggleGroup(new Set(["Software Supply Chain"]), "Container Security");
    assert.deepEqual([...open].sort(), ["Container Security", "Software Supply Chain"]);
    open = toggleGroup(open, "Software Supply Chain");
    assert.deepEqual([...open], ["Container Security"]);
  });

  it("navigating opens the new page's group and leaves the others as they were", () => {
    const before = new Set(["Container Security"]);
    const after = openGroupOfPage(groups, before, "sbom-vex");
    assert.deepEqual([...after].sort(), ["Container Security", "Vulnerability Management"]);
    assert.equal(openGroupOfPage(groups, after, "sbom-vulnerabilities"), after, "already open: same object, no re-render");
    assert.equal(openGroupOfPage(groups, after, "login"), after);
  });

  it("stored values are validated", () => {
    assert.deepEqual(parseOpenGroups('["A","B","A"]'), ["A", "B"]);
    for (const bad of [null, "", "not json", "{}", "[1,2]", '"A"']) assert.equal(parseOpenGroups(bad), null, String(bad));
    assert.equal(serializeOpenGroups(new Set(["B", "A"])), '["A","B"]');
    assert.equal(parseCollapsed("true"), true);
    for (const raw of [null, "", "false", "1", "TRUE"]) assert.equal(parseCollapsed(raw), false, String(raw));
  });

  it("list ids are stable and DOM-safe", () => {
    assert.equal(groupListId("Software Supply Chain"), "sidebar-group-software-supply-chain");
    assert.equal(groupListId("Vulnerability Management"), "sidebar-group-vulnerability-management");
  });
});
