import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { SbomInventoryRelationship } from "../services/sbomInventory.ts";
import {
  COMPONENT_TYPE_OPTIONS, COMPONENT_TYPES, DEFAULT_INVENTORY_FILTERS, DEFAULT_ORDER, componentLabel, componentTypeLabel, countLabel,
  effectiveOrder, hasActiveInventoryFilters, INVENTORY_MAX_OFFSET, INVENTORY_PAGE_SIZES, inventoryListParams, isComponentType,
  isComponentTypeToken, isIdentityKey, isResolvedRelationship, isUuid, isValidSearch, licenseListLabel, licenseValues,
  occurrenceChecksums, occurrenceLicenses, parseInventoryFilters, relatedComponentLabel, serialiseInventoryFilters, truncationNote,
  updateInventoryFilters, type InventoryFilters,
} from "./sbomInventory.ts";

const UUID_A = "55555555-0000-4000-8000-000000000001";
const UUID_B = "aaaaaaaa-0000-4000-8000-000000000001";
const KEY = "0123456789abcdef".repeat(4);
const filters = (over: Partial<InventoryFilters> = {}): InventoryFilters => ({ ...DEFAULT_INVENTORY_FILTERS, ...over });

describe("component type vocabulary (17 values from the SBOM parser)", () => {
  it("is exactly the CycloneDX 1.6 types plus the SPDX-only package purposes", () => {
    const cyclonedx = ["application", "framework", "library", "container", "platform", "operating-system", "device", "device-driver",
                       "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"];
    const spdx = ["application", "framework", "library", "container", "operating-system", "device", "firmware", "source", "archive",
                  "file", "install", "other"];
    assert.equal(COMPONENT_TYPES.length, 17);
    assert.deepEqual([...COMPONENT_TYPES].sort(), [...new Set([...cyclonedx, ...spdx])].sort());
    assert.deepEqual([...COMPONENT_TYPES], [...COMPONENT_TYPES].sort());                       // stable, alphabetical
    assert.equal(COMPONENT_TYPE_OPTIONS.length, 17);
  });

  it("labels, including types outside the vocabulary", () => {
    assert.equal(componentTypeLabel("operating-system"), "Operating system");
    assert.equal(componentTypeLabel("machine-learning-model"), "Machine learning model");
    assert.equal(componentTypeLabel("library"), "Library");
    assert.equal(componentTypeLabel("custom-thing"), "Custom thing");
    assert.equal(componentTypeLabel(null), "—");
  });

  it("membership vs. the backend's token rule", () => {
    assert.ok(isComponentType("library") && !isComponentType("Library") && !isComponentType("custom-thing") && !isComponentType(7));
    assert.ok(isComponentTypeToken("custom-thing") && !isComponentTypeToken("Custom") && !isComponentTypeToken("1lib")
              && !isComponentTypeToken("a".repeat(41)) && isComponentTypeToken("a".repeat(40)));
  });
});

describe("identifiers and search", () => {
  it("UUIDs", () => {
    assert.ok(isUuid(UUID_A) && isUuid(UUID_A.toUpperCase()));
    for (const bad of ["", "1", UUID_A.replace(/-/g, ""), `${UUID_A}x`, `{${UUID_A}}`, "x'; DROP TABLE x; --", null, 5]) assert.ok(!isUuid(bad), String(bad));
  });

  it("identity keys: 64 lowercase hex characters only", () => {
    assert.ok(isIdentityKey(KEY));
    for (const bad of [KEY.toUpperCase(), KEY.slice(1), `${KEY}0`, `${KEY.slice(0, 63)}g`, "", "../x", null]) assert.ok(!isIdentityKey(bad), String(bad));
  });

  it("search: at most 200 characters after trimming", () => {
    assert.ok(isValidSearch("x".repeat(200)) && isValidSearch(`  ${"x".repeat(200)}  `) && !isValidSearch("x".repeat(201)) && isValidSearch(""));
  });
});

describe("URL filters", () => {
  it("defaults for an empty or missing query", () => {
    for (const q of ["", null, undefined, "?"]) assert.deepEqual(parseInventoryFilters(q), DEFAULT_INVENTORY_FILTERS);
  });

  it("round trip: serialise then parse returns the same filters", () => {
    const cases: InventoryFilters[] = [
      filters(), filters({ q: "lodash", type: "library", asset: UUID_A, document: UUID_B, sort: "documents", order: "asc", limit: 100, offset: 300 }),
      filters({ q: "100%_done & a=b #frag / ?x", sort: "occurrences" }), filters({ order: "desc" }), filters({ limit: 200, offset: 100_000 }),
    ];
    for (const f of cases) assert.deepEqual(parseInventoryFilters(serialiseInventoryFilters(f)), f, JSON.stringify(f));
  });

  it("serialises only non-default values, in a fixed order", () => {
    assert.equal(serialiseInventoryFilters(filters()), "");
    assert.equal(serialiseInventoryFilters(filters({ offset: 50, q: "a b", type: "library" })), "q=a+b&type=library&offset=50");
    assert.equal(serialiseInventoryFilters(filters({ sort: "documents", order: "desc" })), "sort=documents");   // desc is its default
    assert.equal(serialiseInventoryFilters(filters({ sort: "documents", order: "asc" })), "sort=documents&order=asc");
    assert.equal(serialiseInventoryFilters(filters({ order: "asc" })), "");                                  // asc is name's default
  });

  it("the URL parameter `type` maps to the backend's `component_type`", () => {
    const f = parseInventoryFilters("type=framework&asset=" + UUID_A + "&document=" + UUID_B);
    assert.equal(f.type, "framework");
    assert.ok(!("component_type" in f));
    const params = inventoryListParams(UUID_B, f);
    assert.equal(params.componentType, "framework");
    assert.equal(params.assetId, UUID_A);
    assert.equal(params.documentId, UUID_B);
    assert.equal(parseInventoryFilters("component_type=framework").type, "");                         // the backend name is not a URL key
  });

  it("drops invalid values (the default applies) and never passes them on", () => {
    const f = parseInventoryFilters([
      `q=${"x".repeat(201)}`, "type=Library", "asset=not-a-uuid", `document=${UUID_B.replace(/-/g, "")}`, "sort=version",
      "order=DESC", "limit=37", "offset=-50",
    ].join("&"));
    assert.deepEqual(f, DEFAULT_INVENTORY_FILTERS);
    assert.deepEqual(inventoryListParams(UUID_A, f), { projectId: UUID_A, q: null, componentType: null, assetId: null, documentId: null,
                                                       sort: "name", order: null, limit: 50, offset: 0, includeFiles: false });
  });

  it("offsets: integers, at most 100000, a multiple of the page size", () => {
    assert.equal(parseInventoryFilters("offset=100").offset, 100);
    assert.equal(parseInventoryFilters(`offset=${INVENTORY_MAX_OFFSET}`).offset, INVENTORY_MAX_OFFSET);
    for (const bad of ["offset=100050", "offset=1.5", "offset=1e3", "offset=25", "offset=abc", "offset=", `offset=${INVENTORY_MAX_OFFSET + 50}`]) {
      assert.equal(parseInventoryFilters(bad).offset, 0, bad);
    }
    assert.equal(parseInventoryFilters("limit=200&offset=400").offset, 400);
    assert.equal(parseInventoryFilters("limit=200&offset=100").offset, 0);
  });

  it("limits: only the offered page sizes", () => {
    for (const size of INVENTORY_PAGE_SIZES) assert.equal(parseInventoryFilters(`limit=${size}`).limit, size);
    for (const bad of ["limit=0", "limit=201", "limit=500", "limit=25", "limit=-50"]) assert.equal(parseInventoryFilters(bad).limit, 50, bad);
  });

  it("search: trimmed, up to 200 characters, special characters kept literally", () => {
    assert.equal(parseInventoryFilters("q=%20%20lodash%20%20").q, "lodash");
    assert.equal(parseInventoryFilters(`q=${"y".repeat(200)}`).q, "y".repeat(200));
    const special = "100%_x\\y & z=1 ' \" < >";
    const f = parseInventoryFilters(new URLSearchParams({ q: special }).toString());
    assert.equal(f.q, special);
    assert.equal(inventoryListParams(UUID_A, f).q, special);
  });

  it("UUID filters are normalised to lowercase", () => {
    assert.equal(parseInventoryFilters(`asset=${UUID_B.toUpperCase()}`).asset, UUID_B);
  });

  it("changes return to the first page; a sort change resets the order", () => {
    const start = filters({ offset: 200, sort: "documents", order: "asc", limit: 100 });
    assert.equal(updateInventoryFilters(start, { offset: 300 }).offset, 300);
    for (const patch of [{ q: "x" }, { type: "library" as const }, { asset: UUID_A }, { document: UUID_B }, { limit: 200 }, { order: "desc" as const }]) {
      assert.equal(updateInventoryFilters(start, patch).offset, 0, JSON.stringify(patch));
    }
    const resorted = updateInventoryFilters(start, { sort: "occurrences" });
    assert.deepEqual([resorted.sort, resorted.order, resorted.offset], ["occurrences", "", 0]);
    assert.equal(updateInventoryFilters(start, { sort: "name", order: "desc" }).order, "desc");
    assert.equal(updateInventoryFilters(start, { q: "x".repeat(201) }).q, "");                       // still validated
  });

  it("active filters and the effective order", () => {
    assert.ok(!hasActiveInventoryFilters(filters({ sort: "documents", offset: 50 })));
    for (const over of [{ q: "x" }, { type: "data" as const }, { asset: UUID_A }, { document: UUID_B }]) assert.ok(hasActiveInventoryFilters(filters(over)));
    assert.equal(effectiveOrder({ sort: "name", order: "" }), "asc");
    assert.equal(effectiveOrder({ sort: "documents", order: "" }), DEFAULT_ORDER.documents);
    assert.equal(effectiveOrder({ sort: "occurrences", order: "asc" }), "asc");
  });

  it("API parameters: empty filters become null, the order only when chosen", () => {
    assert.deepEqual(inventoryListParams(UUID_A, filters({ q: "lodash", sort: "occurrences", order: "asc", limit: 200, offset: 400 })),
                     { projectId: UUID_A, q: "lodash", componentType: null, assetId: null, documentId: null, sort: "occurrences",
                       order: "asc", limit: 200, offset: 400, includeFiles: false });
  });
});

describe("display helpers", () => {
  it("component label", () => {
    assert.equal(componentLabel({ name: "lodash", version: "4.17.21" }), "lodash 4.17.21");
    assert.equal(componentLabel({ name: "internal", version: null }), "internal");
  });

  it("licence values and list labels with truncation", () => {
    const lic = [{ kind: "id", value: "MIT" }, { kind: "id", value: "MIT" }, { kind: "noassertion", value: "NOASSERTION" }, { kind: "expression", value: "MIT OR ISC" }];
    assert.deepEqual(licenseValues(lic), ["MIT", "MIT OR ISC"]);
    assert.equal(licenseListLabel(lic, false), "MIT, MIT OR ISC");
    assert.equal(licenseListLabel(lic, true), "MIT, MIT OR ISC and more");
    assert.equal(licenseListLabel([], false), "—");
    assert.equal(licenseListLabel([], true), "More licences not shown");
  });

  it("truncation notes", () => {
    assert.equal(truncationNote("licences", 50, false), null);
    assert.equal(truncationNote("licences", 50, true), "Showing the first 50 licences; more exist in this project.");
    assert.equal(truncationNote("checksums", 20, true), "Showing the first 20 checksums; more exist in this project.");
    assert.equal(truncationNote("versions", 50, true), "Showing the first 50 other versions; more exist in this project.");
  });

  it("occurrence licences and checksums keep only well-formed objects", () => {
    assert.deepEqual(occurrenceLicenses([{ kind: "id", value: "MIT", source: "declared" }, { value: "ISC" }, "MIT", null, { kind: "id" }, { value: 3 }]),
                     [{ kind: "id", value: "MIT" }, { kind: "", value: "ISC" }]);
    assert.deepEqual(occurrenceChecksums([{ algorithm: "SHA-256", value: "ab" }, { algorithm: "SHA-1" }, 7, null, { value: "x" }]),
                     [{ algorithm: "SHA-256", value: "ab" }]);
  });

  it("relationships: resolved ends by name, unresolved by the raw reference", () => {
    const base: SbomInventoryRelationship = { relationship_type: "depends_on", resolution: "resolved", related_identity_key: KEY,
      related_reference: "pkg:npm/lodash@4.17.21", related_name: "lodash", related_version: "4.17.21", related_group_name: null,
      related_component_type: "library", related_purl: "pkg:npm/lodash@4.17.21", document_count: 2 };
    assert.ok(isResolvedRelationship(base));
    assert.equal(relatedComponentLabel(base), "lodash 4.17.21");
    const unresolved = { ...base, resolution: "unresolved", related_identity_key: null, related_reference: "pkg:npm/ghost@1", related_name: null,
                         related_version: null, related_purl: null };
    assert.ok(!isResolvedRelationship(unresolved));
    assert.equal(relatedComponentLabel(unresolved), "pkg:npm/ghost@1");
  });

  it("counts", () => {
    assert.equal(countLabel(1, "document"), "1 document");
    assert.equal(countLabel(3, "occurrence"), "3 occurrences");
  });
});

describe("component detail helpers (5C.4)", () => {
  it("tabs: only the four known sections, everything else is the overview", async () => {
    const { COMPONENT_DETAIL_TABS, componentDetailTab } = await import("./sbomInventory.ts");
    assert.deepEqual([...COMPONENT_DETAIL_TABS], ["overview", "occurrences", "dependencies", "dependents"]);
    for (const tab of COMPONENT_DETAIL_TABS) assert.equal(componentDetailTab(tab), tab);
    for (const bad of [undefined, null, "", "Occurrences", "versions", "../x"]) assert.equal(componentDetailTab(bad), "overview", String(bad));
  });

  it("the Vulnerabilities tab exists only while its module is enabled (2A.4)", async () => {
    const { componentDetailTab, VULNERABILITIES_TAB } = await import("./sbomInventory.ts");
    assert.equal(componentDetailTab("vulnerabilities"), "overview");
    assert.equal(componentDetailTab("vulnerabilities", { vulnerabilities: false }), "overview");
    assert.equal(componentDetailTab("vulnerabilities", { vulnerabilities: true }), VULNERABILITIES_TAB);
    assert.equal(componentDetailTab("occurrences", { vulnerabilities: true }), "occurrences");
  });

  it("error views by status never echo server text", async () => {
    const { componentDetailErrorView } = await import("./sbomInventory.ts");
    assert.equal(componentDetailErrorView(404).kind, "not-found");
    assert.equal(componentDetailErrorView(403).kind, "forbidden");
    assert.equal(componentDetailErrorView(422).kind, "invalid");
    assert.equal(componentDetailErrorView(401).kind, "session");
    for (const status of [500, 502, 503, null, undefined]) {
      const view = componentDetailErrorView(status);
      assert.equal(view.kind, "failed");
      assert.equal(view.message, "The component could not be loaded. Try again in a moment.");
    }
  });

  it("occurrence page size and version label", async () => {
    const { OCCURRENCE_PAGE_SIZE, INVENTORY_MAX_LIMIT: max, versionLabel } = await import("./sbomInventory.ts");
    assert.ok(OCCURRENCE_PAGE_SIZE >= 1 && OCCURRENCE_PAGE_SIZE <= max);
    assert.equal(versionLabel("1.2.3"), "1.2.3");
    assert.equal(versionLabel(null), "No version");
    assert.equal(versionLabel(""), "No version");
  });
});

describe("component relationship helpers (5C.5)", () => {
  it("only the relationship tabs map to a direction", async () => {
    const { COMPONENT_DETAIL_TABS, relationshipDirection } = await import("./sbomInventory.ts");
    assert.deepEqual(COMPONENT_DETAIL_TABS.map(relationshipDirection), [null, null, "dependencies", "dependents"]);
  });

  it("page size is bounded and resolution labels never claim an unknown value is resolved", async () => {
    const { RELATIONSHIP_PAGE_SIZE, INVENTORY_MAX_LIMIT: max, relationshipResolutionLabel } = await import("./sbomInventory.ts");
    assert.ok(RELATIONSHIP_PAGE_SIZE >= 1 && RELATIONSHIP_PAGE_SIZE <= max);
    assert.equal(relationshipResolutionLabel("resolved"), "Resolved");
    for (const other of ["unresolved", "", "RESOLVED", "partial"]) assert.equal(relationshipResolutionLabel(other), "Unresolved reference");
  });

  it("error views: curated per direction, statuses shared with the detail", async () => {
    const { relationshipErrorView } = await import("./sbomInventory.ts");
    assert.equal(relationshipErrorView(404, "dependencies").kind, "not-found");
    assert.equal(relationshipErrorView(403, "dependents").kind, "forbidden");
    assert.equal(relationshipErrorView(401, "dependents").kind, "session");
    assert.deepEqual(relationshipErrorView(500, "dependencies"),
                     { kind: "failed", title: "Dependencies unavailable", message: "The dependencies of this component could not be loaded. Try again in a moment." });
    assert.equal(relationshipErrorView(null, "dependents").title, "Dependents unavailable");
  });
});

describe("file entries (D-09)", () => {
  it("are off by default, round-trip as files=1 and count as an active filter", () => {
    assert.equal(DEFAULT_INVENTORY_FILTERS.files, false);
    const on = parseInventoryFilters("q=apt&files=1");
    assert.equal(on.files, true);
    assert.equal(serialiseInventoryFilters(on), "q=apt&files=1");
    assert.equal(inventoryListParams(UUID_A, on).includeFiles, true);
    assert.ok(hasActiveInventoryFilters({ ...DEFAULT_INVENTORY_FILTERS, files: true }));
    for (const bad of ["files=true", "files=0", "files=", "files=yes"]) assert.equal(parseInventoryFilters(bad).files, false, bad);
    assert.equal(serialiseInventoryFilters(DEFAULT_INVENTORY_FILTERS), "");
  });

  it("changing it returns to the first page", () => {
    const at = parseInventoryFilters("offset=100");
    assert.equal(updateInventoryFilters(at, { files: true }).offset, 0);
  });
});
