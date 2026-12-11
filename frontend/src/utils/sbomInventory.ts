/**
 * Project-wide SBOM component inventory: validation, URL filters and display
 * helpers (checkpoint 5C.2). Pure functions (no React, no window), so they run
 * under `node --test`.
 *
 * The inventory page keeps its filters in the hash query (decision 6 of 5C):
 *
 *   #/sbom-inventory?q=lodash&type=library&asset=<uuid>&document=<uuid>&sort=documents&order=asc&limit=100&offset=200
 *
 * Every value read from the URL is validated with the backend's own rules
 * (backend/app/modules/sbom/routes.py); anything unknown or malformed is
 * dropped (the default applies), never guessed and never sent to the server.
 *
 * Naming: the URL parameter is `type`; the backend parameter is
 * `component_type`. inventoryListParams() is the one place that maps them.
 */
import type { InventoryListParams, InventoryOrder, InventorySort, RelationshipDirection, SbomInventoryLicense,
  SbomInventoryRelationship } from "../services/sbomInventory.ts";

// ---------------------------------------------------------------- backend limits (routes.py)

export const INVENTORY_MAX_LIMIT = 200;              // MAX_PAGE
export const INVENTORY_MAX_OFFSET = 100_000;         // MAX_INVENTORY_OFFSET
export const INVENTORY_MAX_SEARCH_LENGTH = 200;      // MAX_SEARCH_CHARS
export const INVENTORY_DEFAULT_LIMIT = 50;
/** Page sizes offered by the UI (all within the backend's 1..200). */
export const INVENTORY_PAGE_SIZES: readonly number[] = [50, 100, 200];
// Server-side caps of the response lists (repository.py), for "more not shown" notes.
export const LIST_LICENSE_CAP = 10;                  // MAX_INVENTORY_LICENSES (list rows)
export const DETAIL_LICENSE_CAP = 50;                // MAX_DETAIL_LICENSES
export const DETAIL_CHECKSUM_CAP = 20;               // MAX_DETAIL_CHECKSUMS
export const OTHER_VERSIONS_CAP = 50;                // MAX_OTHER_VERSIONS

export const INVENTORY_SORTS: readonly InventorySort[] = ["name", "documents", "occurrences"];
export const INVENTORY_ORDERS: readonly InventoryOrder[] = ["asc", "desc"];
/** The backend's default order per sort (DEFAULT_ORDER in repository.py). */
export const DEFAULT_ORDER: Readonly<Record<InventorySort, InventoryOrder>> = { name: "asc", documents: "desc", occurrences: "desc" };
export const RELATIONSHIP_DIRECTIONS: readonly RelationshipDirection[] = ["dependencies", "dependents"];

// ---------------------------------------------------------------- component types (decision 4: fixed list of 17)

/**
 * The component types the SBOM parser produces: CycloneDX 1.6 component.type
 * (13) plus the SPDX 2.3 primaryPackagePurpose values CycloneDX lacks (4).
 * Source: backend/app/modules/sbom/normalization/components.py
 * (CYCLONEDX_COMPONENT_TYPES | SPDX_PACKAGE_PURPOSES).
 */
export const COMPONENT_TYPES = [
  "application", "archive", "container", "cryptographic-asset", "data", "device", "device-driver", "file", "firmware",
  "framework", "install", "library", "machine-learning-model", "operating-system", "other", "platform", "source",
] as const;
export type ComponentType = (typeof COMPONENT_TYPES)[number];

const COMPONENT_TYPE_SET: ReadonlySet<string> = new Set(COMPONENT_TYPES);
/** sbom_components.component_type CHECK and the route's `component_type` pattern. */
const COMPONENT_TYPE_TOKEN = /^[a-z][a-z0-9-]{0,39}$/;

export const isComponentType = (value: unknown): value is ComponentType => typeof value === "string" && COMPONENT_TYPE_SET.has(value);
/** Any value the backend accepts as `component_type` (the filter UI offers only COMPONENT_TYPES). */
export const isComponentTypeToken = (value: unknown): value is string => typeof value === "string" && COMPONENT_TYPE_TOKEN.test(value);

/** "operating-system" -> "Operating system"; null -> "—". Also used for types outside the vocabulary. */
export function componentTypeLabel(type: string | null | undefined): string {
  if (!type) return "—";
  const words = type.replace(/-/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export const COMPONENT_TYPE_OPTIONS: ReadonlyArray<{ value: ComponentType; label: string }> =
  COMPONENT_TYPES.map((value) => ({ value, label: componentTypeLabel(value) }));

// ---------------------------------------------------------------- identifiers

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** sbom_components.identity_key: SHA-256, 64 lowercase hex characters (IdentityKey path pattern). */
const IDENTITY_KEY = /^[0-9a-f]{64}$/;

export const isUuid = (value: unknown): value is string => typeof value === "string" && UUID.test(value);
export const isIdentityKey = (value: unknown): value is string => typeof value === "string" && IDENTITY_KEY.test(value);

/** A search the backend accepts: at most 200 characters after trimming (blank = no search). */
export const isValidSearch = (value: string): boolean => value.trim().length <= INVENTORY_MAX_SEARCH_LENGTH;

// ---------------------------------------------------------------- URL filters

export interface InventoryFilters {
  /** Free text, matched literally (case-insensitive) against name, group and purl. "" = none. */
  q: string;
  /** URL `type`; sent as `component_type`. "" = all types. */
  type: ComponentType | "";
  /** URL `asset` (lowercase UUID); sent as `asset_id`. "" = all assets. */
  asset: string;
  /** URL `document` (lowercase UUID); sent as `document_id`. "" = all documents. */
  document: string;
  sort: InventorySort;
  /** "" = the backend default for the sort. */
  order: InventoryOrder | "";
  limit: number;
  offset: number;
  /** URL `files=1`; sent as `include_files`. Off: packages only (Syft lists every file of an image as a `file`
   *  component); choosing the `file` type lists files either way. */
  files: boolean;
}

export const DEFAULT_INVENTORY_FILTERS: Readonly<InventoryFilters> = {
  q: "", type: "", asset: "", document: "", sort: "name", order: "", limit: INVENTORY_DEFAULT_LIMIT, offset: 0, files: false,
};

const URL_KEYS = ["q", "type", "asset", "document", "files", "sort", "order", "limit", "offset"] as const;
const DIGITS = /^\d{1,7}$/;

function parseInteger(raw: string | null): number | null {
  return raw !== null && DIGITS.test(raw) ? Number(raw) : null;
}

/**
 * Filters from a hash query (without "?"). Each parameter is validated on its
 * own; an invalid one falls back to its default and never reaches the API:
 *
 *   q       trimmed; dropped when longer than 200 characters
 *   type    one of the 17 COMPONENT_TYPES
 *   asset, document   UUIDs (normalised to lowercase)
 *   sort    name | documents | occurrences          order  asc | desc
 *   limit   one of INVENTORY_PAGE_SIZES              offset 0..100000 and a multiple of limit
 */
export function parseInventoryFilters(query: string | null | undefined): InventoryFilters {
  const params = new URLSearchParams((query ?? "").replace(/^\?/, ""));
  const out: InventoryFilters = { ...DEFAULT_INVENTORY_FILTERS };
  const q = (params.get("q") ?? "").trim();
  if (q && q.length <= INVENTORY_MAX_SEARCH_LENGTH) out.q = q;
  const type = params.get("type");
  if (isComponentType(type)) out.type = type;
  const asset = params.get("asset");
  if (isUuid(asset)) out.asset = asset.toLowerCase();
  const document = params.get("document");
  if (isUuid(document)) out.document = document.toLowerCase();
  const sort = params.get("sort");
  if ((INVENTORY_SORTS as readonly string[]).includes(sort ?? "")) out.sort = sort as InventorySort;
  const order = params.get("order");
  if ((INVENTORY_ORDERS as readonly string[]).includes(order ?? "")) out.order = order as InventoryOrder;
  const limit = parseInteger(params.get("limit"));
  if (limit !== null && INVENTORY_PAGE_SIZES.includes(limit)) out.limit = limit;
  const offset = parseInteger(params.get("offset"));
  if (offset !== null && offset <= INVENTORY_MAX_OFFSET && offset % out.limit === 0) out.offset = offset;
  out.files = params.get("files") === "1";
  return out;
}

/** The hash query (without "?") for filters: defaults are omitted, keys in a fixed order. */
export function serialiseInventoryFilters(filters: InventoryFilters): string {
  const f = sanitiseInventoryFilters(filters);
  const values: Record<(typeof URL_KEYS)[number], string> = {
    q: f.q, type: f.type, asset: f.asset, document: f.document, files: f.files ? "1" : "",
    sort: f.sort === DEFAULT_INVENTORY_FILTERS.sort ? "" : f.sort,
    order: f.order === "" || f.order === DEFAULT_ORDER[f.sort] ? "" : f.order,
    limit: f.limit === DEFAULT_INVENTORY_FILTERS.limit ? "" : String(f.limit),
    offset: f.offset === 0 ? "" : String(f.offset),
  };
  const params = new URLSearchParams();
  for (const key of URL_KEYS) if (values[key]) params.set(key, values[key]);
  return params.toString();
}

/** Programmatic filters through the same rules as the URL (what the page may send). */
export function sanitiseInventoryFilters(filters: InventoryFilters): InventoryFilters {
  const params = new URLSearchParams();
  params.set("q", filters.q);
  params.set("type", filters.type);
  params.set("asset", filters.asset);
  params.set("document", filters.document);
  if (filters.files) params.set("files", "1");
  params.set("sort", filters.sort);
  params.set("order", filters.order);
  params.set("limit", String(filters.limit));
  params.set("offset", String(filters.offset));
  return parseInventoryFilters(params.toString());
}

/**
 * New filters after a change. Anything other than `offset` (search, type,
 * asset, document, sort, order, page size) returns to the first page, so a
 * narrower result is never asked for at an offset past its end.
 */
export function updateInventoryFilters(current: InventoryFilters, patch: Partial<InventoryFilters>): InventoryFilters {
  const next = { ...current, ...patch };
  const onlyOffset = Object.keys(patch).every((key) => key === "offset");
  if (!onlyOffset) next.offset = 0;
  if (patch.sort !== undefined && patch.sort !== current.sort && patch.order === undefined) next.order = "";
  return sanitiseInventoryFilters(next);
}

export const hasActiveInventoryFilters = (f: InventoryFilters): boolean => !!(f.q || f.type || f.asset || f.document || f.files);

/** The order actually applied (explicit, or the backend default for the sort). */
export const effectiveOrder = (f: Pick<InventoryFilters, "sort" | "order">): InventoryOrder => f.order || DEFAULT_ORDER[f.sort];

/**
 * Filters -> API parameters. The ONE place where URL names map to backend
 * names: type -> componentType (component_type), asset -> assetId (asset_id),
 * document -> documentId (document_id). Empty filters become null (not sent).
 */
export function inventoryListParams(projectId: string, filters: InventoryFilters): InventoryListParams {
  const f = sanitiseInventoryFilters(filters);
  return {
    projectId, q: f.q || null, componentType: f.type || null, assetId: f.asset || null, documentId: f.document || null,
    sort: f.sort, order: f.order || null, limit: f.limit, offset: f.offset, includeFiles: f.files,
  };
}

// ---------------------------------------------------------------- display

/** "lodash 4.17.21", or the name alone when there is no version. */
export const componentLabel = (c: { name: string; version: string | null }): string => (c.version ? `${c.name} ${c.version}` : c.name);

/** Licence values, deduplicated in order; NOASSERTION is not a licence (as utils/sbom.ts licenseSummary). */
export function licenseValues(licenses: ReadonlyArray<{ value: string }>): string[] {
  return [...new Set(licenses.map((l) => l.value).filter((v) => v && v !== "NOASSERTION"))];
}

/** "MIT, Apache-2.0", "MIT, Apache-2.0 and more" when the server capped the list, or "—". */
export function licenseListLabel(licenses: ReadonlyArray<SbomInventoryLicense>, truncated: boolean): string {
  const values = licenseValues(licenses);
  if (!values.length) return truncated ? "More licences not shown" : "—";
  return truncated ? `${values.join(", ")} and more` : values.join(", ");
}

/** A note under a capped list, or null when nothing was left out. */
export function truncationNote(kind: "licences" | "checksums" | "versions", shown: number, truncated: boolean): string | null {
  if (!truncated) return null;
  const noun = { licences: "licences", checksums: "checksums", versions: "other versions" }[kind];
  return `Showing the first ${shown} ${noun}; more exist in this project.`;
}

/** Licences of one occurrence (list[Any] in the schema): only well-formed {kind, value} objects. */
export function occurrenceLicenses(raw: readonly unknown[]): SbomInventoryLicense[] {
  const out: SbomInventoryLicense[] = [];
  for (const item of raw) {
    if (item && typeof item === "object" && typeof (item as { value?: unknown }).value === "string") {
      const kind = (item as { kind?: unknown }).kind;
      out.push({ kind: typeof kind === "string" ? kind : "", value: (item as { value: string }).value });
    }
  }
  return out;
}

/** Checksums of one occurrence (list[Any] in the schema): only well-formed {algorithm, value} objects. */
export function occurrenceChecksums(raw: readonly unknown[]): Array<{ algorithm: string; value: string }> {
  const out: Array<{ algorithm: string; value: string }> = [];
  for (const item of raw) {
    const c = item as { algorithm?: unknown; value?: unknown } | null;
    if (c && typeof c === "object" && typeof c.algorithm === "string" && typeof c.value === "string") out.push({ algorithm: c.algorithm, value: c.value });
  }
  return out;
}

export const isResolvedRelationship = (r: Pick<SbomInventoryRelationship, "resolution" | "related_identity_key">): boolean =>
  r.resolution === "resolved" && r.related_identity_key !== null;

/** The related end: "name version" when resolved, otherwise the raw reference as returned (never invented). */
export function relatedComponentLabel(r: SbomInventoryRelationship): string {
  if (isResolvedRelationship(r) && r.related_name) return componentLabel({ name: r.related_name, version: r.related_version });
  return r.related_reference;
}

/** "1 document" / "3 documents" (also for occurrences). */
export const countLabel = (n: number, noun: "document" | "occurrence"): string => `${n} ${noun}${n === 1 ? "" : "s"}`;

// ---------------------------------------------------------------- component detail (checkpoint 5C.4)

/** Sections of `#/sbom-inventory/<identity_key>/<section>` (the relationship tabs since 5C.5). */
export const COMPONENT_DETAIL_TABS = ["overview", "occurrences", "dependencies", "dependents"] as const;
/** Shown only while the "sbom-vulnerabilities" module is enabled (Phase 2A); not part of the base tabs. */
export const VULNERABILITIES_TAB = "vulnerabilities" as const;
export type ComponentDetailTab = (typeof COMPONENT_DETAIL_TABS)[number] | typeof VULNERABILITIES_TAB;

/** A route section as a known tab; anything else (missing, unknown, mixed case) is the overview. */
export const componentDetailTab = (section: string | null | undefined, options: { vulnerabilities?: boolean } = {}): ComponentDetailTab =>
  section === VULNERABILITIES_TAB && options.vulnerabilities ? VULNERABILITIES_TAB
    : (COMPONENT_DETAIL_TABS as readonly string[]).includes(section ?? "") ? (section as ComponentDetailTab) : "overview";

/** Occurrences per detail request (the backend accepts 1..200; one bounded page at a time). */
export const OCCURRENCE_PAGE_SIZE = 50;

export interface DetailErrorView { kind: "not-found" | "forbidden" | "invalid" | "session" | "failed"; title: string; message: string }

/**
 * What the component detail shows for a failed request, by HTTP status only:
 * the server's own text is never shown (a 5xx or network failure gets a
 * generic message). `null` status = no HTTP response (network, timeout, input).
 */
export function componentDetailErrorView(status: number | null | undefined): DetailErrorView {
  if (status === 404) {
    return { kind: "not-found", title: "Component not found",
             message: "This component version is not part of the selected project, or the project is not available to you." };
  }
  if (status === 403) return { kind: "forbidden", title: "No access", message: "Your account cannot view this project's components." };
  if (status === 422 || status === 400) return { kind: "invalid", title: "Invalid component link", message: "This component link is not valid." };
  if (status === 401) return { kind: "session", title: "Session ended", message: "Sign in again to continue." };
  return { kind: "failed", title: "Component unavailable", message: "The component could not be loaded. Try again in a moment." };
}

/** "4.17.21", or "No version" when the SBOM states none. */
export const versionLabel = (version: string | null | undefined): string => (version ? version : "No version");

// ---------------------------------------------------------------- component relationships (checkpoint 5C.5)

/** Relationships per request (the backend accepts 1..200; one bounded page at a time). */
export const RELATIONSHIP_PAGE_SIZE = 50;

/** The relationship tab of a detail section, or null for the other tabs. */
export const relationshipDirection = (tab: ComponentDetailTab): RelationshipDirection | null =>
  tab === "dependencies" || tab === "dependents" ? tab : null;

/** "Resolved" / "Unresolved reference": the backend sends "resolved" or "unresolved"; anything else is shown as unresolved. */
export const relationshipResolutionLabel = (resolution: string): string => (resolution === "resolved" ? "Resolved" : "Unresolved reference");

/**
 * What a relationship tab shows for a failed request, by HTTP status only
 * (the server's own text is never shown). Same statuses as the detail, with
 * wording for the relationship list.
 */
export function relationshipErrorView(status: number | null | undefined, direction: RelationshipDirection): DetailErrorView {
  const view = componentDetailErrorView(status);
  if (view.kind !== "failed") return view;
  const noun = direction === "dependencies" ? "dependencies" : "dependents";
  return { kind: "failed", title: `${noun[0].toUpperCase()}${noun.slice(1)} unavailable`,
           message: `The ${noun} of this component could not be loaded. Try again in a moment.` };
}
