/**
 * Pure helpers for the Assets page: labels, per-type field definitions,
 * validators that mirror backend/app/schemas/asset.py (same rules, same
 * messages where practical), request bodies, filtering and error mapping.
 *
 * Nothing here touches the network: no DNS, no HTTP, no scanning. The
 * backend re-validates everything and is the only authority for scope.
 */
import type {
  Asset, AssetAttributes, AssetCreate, AssetCriticality, AssetExposure, AssetType, AssetUpdate, DecisionReason, RetiredAssetType,
} from "../services/assets";

/** Retired cloud types: displayable for historical rows, never registrable or editable. */
export const isRetiredAssetType = (type: AssetType): type is RetiredAssetType => type === "cloud_account" || type === "kubernetes_cluster";

export const assetTypeLabel: Record<AssetType, string> = {
  domain: "Domain", ip_address: "IP address", network_range: "Network range", web_application: "Web application",
  api: "API", mobile_application: "Mobile application", container_image: "Container image",
  // Retired types: display-only fallback for historical rows the API may still return.
  cloud_account: "Cloud account (retired)", kubernetes_cluster: "Kubernetes cluster (retired)",
};

const RETIRED_TARGET = { label: "Target", placeholder: "", hint: "Retired asset type; kept for history only and cannot be registered or edited." };

/** What the target field means per type (shown as label/placeholder/hint). */
export const targetSpec: Record<AssetType, { label: string; placeholder: string; hint: string }> = {
  domain: { label: "Domain", placeholder: "shop.example.com", hint: "Bare hostname: no scheme, path, port or wildcard." },
  ip_address: { label: "IP address", placeholder: "203.0.113.7", hint: "A single IPv4 or IPv6 address." },
  network_range: { label: "Network range (CIDR)", placeholder: "10.0.0.0/24", hint: "Prefix length required; host bits must be zero." },
  web_application: { label: "Application URL", placeholder: "https://shop.example.com/app", hint: "http(s) URL with a host; no credentials or fragment." },
  api: { label: "API base URL", placeholder: "https://api.example.com/v2", hint: "http(s) URL with a host; no credentials or fragment." },
  mobile_application: { label: "Application id", placeholder: "com.example.app", hint: "Reverse-DNS package / bundle id." },
  container_image: { label: "Image reference", placeholder: "ghcr.io/org/app:1.4.2",
                     hint: "registry/repository:tag or @sha256:<digest>; no scheme. A digest pins the exact image." },
  cloud_account: RETIRED_TARGET,
  kubernetes_cluster: RETIRED_TARGET,
};

export const MOBILE_PLATFORMS = ["android", "ios"] as const;

/** Attribute fields the form shows per type (the backend's per-type keys). */
export interface AttributeField { key: string; label: string; required?: boolean; choices?: readonly string[]; placeholder?: string; hint?: string }
export const attributeFields: Record<AssetType, AttributeField[]> = {
  domain: [], ip_address: [], network_range: [], web_application: [],
  api: [{ key: "spec_url", label: "OpenAPI spec URL", placeholder: "https://api.example.com/openapi.json", hint: "Optional http(s) URL." }],
  mobile_application: [
    { key: "platform", label: "Platform", required: true, choices: MOBILE_PLATFORMS },
    { key: "file_name", label: "Build file name", placeholder: "app-release.apk", hint: "Optional; plain name ending in .apk or .ipa." },
    { key: "version", label: "Version", placeholder: "1.4.2", hint: "Optional." },
  ],
  // Retired types have no form fields; stored attributes are preserved untouched.
  container_image: [],
  cloud_account: [], kubernetes_cluster: [],
};

// ---------------------------------------------------------------- validators (mirror schemas/asset.py)
const HOST_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const ANDROID_ID = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/;
const SAFE_FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\.(apk|ipa)$/;
const VERSION = /^[A-Za-z0-9._+-]{1,50}$/;
const ATTR_KEY = /^[a-z][a-z0-9_]*$/;
const SECRET_KEY_MARKERS = ["secret", "password", "passwd", "token", "credential", "private", "apikey", "api_key"];

export function validateDomain(value: string): string | null {
  const v = value.trim().toLowerCase().replace(/\.+$/, "");
  if (/:\/\/|[/:@*]/.test(v)) return "Domain must be a bare hostname: no scheme, path, port, userinfo or wildcard.";
  if (!v || v.length > 253) return "Domain must be between 1 and 253 characters.";
  if (!/^[\x21-\x7e]+$/.test(v)) return "Use the ASCII (punycode) form of internationalised names.";
  const labels = v.split(".");
  if (labels.length < 2 || labels.some((l) => !HOST_LABEL.test(l))) return "Domain is not a valid hostname (e.g. shop.example.com).";
  if (/^\d+$/.test(labels[labels.length - 1])) return "Domain top-level label must not be numeric; use IP address for IPs.";
  return null;
}

export const isIPv4 = (v: string): boolean => {
  const parts = v.split(".");
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 && (p === "0" || !p.startsWith("0")));
};

export function isIPv6(v: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(v) || v.includes(":::")) return false;
  const parts = v.split("::");
  if (parts.length > 2) return false;
  const expand = (s: string) => (s === "" ? [] : s.split(":"));
  const groups = [...expand(parts[0]), ...(parts.length === 2 ? expand(parts[1]) : [])];
  let count = groups.length;
  const last = groups[groups.length - 1];
  if (last !== undefined && last.includes(".")) {
    if (!isIPv4(last)) return false;
    groups.pop();
    count += 1; // an embedded IPv4 tail counts as two 16-bit groups
  }
  if (groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return parts.length === 2 ? count < 8 : count === 8;
}

export function validateIpAddress(value: string): string | null {
  const v = value.trim();
  return isIPv4(v) || isIPv6(v) ? null : "Enter a valid IPv4 or IPv6 address.";
}

export function validateNetworkRange(value: string): string | null {
  const v = value.trim();
  if (!v.includes("/")) return "Network range must include a prefix length (e.g. 10.0.0.0/24); use IP address for a single host.";
  const [addr, prefixText, ...rest] = v.split("/");
  const prefix = Number(prefixText);
  const bad = "Network range must be a valid CIDR with host bits zero (e.g. 10.0.0.0/24).";
  if (rest.length || !/^\d{1,3}$/.test(prefixText)) return bad;
  if (isIPv4(addr)) {
    if (prefix > 32) return bad;
    const n = addr.split(".").reduce((acc, p) => acc * 256 + Number(p), 0);
    const hostBits = 32 - prefix;
    return hostBits === 0 || n % 2 ** hostBits === 0 ? null : bad;
  }
  if (isIPv6(addr)) {
    if (prefix > 128) return bad;
    return ipv6HostBitsZero(addr, prefix) ? null : bad;
  }
  return bad;
}

function ipv6HostBitsZero(addr: string, prefix: number): boolean {
  // Expand to 8 groups, then check that every bit after `prefix` is zero.
  const [head, tail] = addr.includes("::") ? addr.split("::") : [addr, null];
  const toGroups = (s: string) => (s ? s.split(":") : []);
  let h = toGroups(head);
  let t = tail === null ? [] : toGroups(tail);
  const expandV4 = (groups: string[]) => {
    const last = groups[groups.length - 1];
    if (last?.includes(".")) {
      const [a, b, c, d] = last.split(".").map(Number);
      groups.splice(-1, 1, ((a << 8) | b).toString(16), ((c << 8) | d).toString(16));
    }
    return groups;
  };
  h = expandV4(h); t = expandV4(t);
  const missing = 8 - h.length - t.length;
  const groups = [...h, ...Array(Math.max(0, missing)).fill("0"), ...t];
  let bits = 0n;
  for (const g of groups) bits = (bits << 16n) | BigInt(parseInt(g, 16));
  const hostBits = BigInt(128 - prefix);
  return hostBits === 0n || (bits & ((1n << hostBits) - 1n)) === 0n;
}

export function validateHttpUrl(value: string, what = "URL"): string | null {
  const v = value.trim();
  if (/\s/.test(v)) return `${what} must not contain whitespace.`;
  let url: URL;
  try { url = new URL(v); } catch { return `${what} must be an http or https URL with a host.`; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return `${what} must use http or https.`;
  if (!url.hostname) return `${what} must include a host.`;
  if (url.username || url.password) return `${what} must not contain credentials.`;
  if (url.hash) return `${what} must not contain a fragment.`;
  return null;
}

export function validateMobileId(value: string): string | null {
  const v = value.trim();
  return ANDROID_ID.test(v) && v.length <= 255 ? null : "Mobile application id must be a reverse-DNS id (e.g. com.example.app).";
}

/** Mirrors app/modules/container/reference.py (the backend re-validates and canonicalises). */
export function validateImageReference(value: string): string | null {
  const v = value.trim();
  if (/:\/\//.test(v)) return "Use an image reference such as ghcr.io/org/app:1.2, not a URL.";
  if (/[\s\\?#;&|\x60$<>'"]/.test(v)) return "Image reference contains characters that are not allowed.";
  const [name, digest, extra] = v.split("@");
  if (extra !== undefined) return "Image reference may contain at most one @digest.";
  if (digest !== undefined && !/^sha256:[a-fA-F0-9]{64}$/.test(digest)) return "Only sha256 digests are accepted (sha256:<64 hex digits>).";
  const slash = name.indexOf("/");
  const first = slash > 0 ? name.slice(0, slash) : "";
  const hasRegistry = slash > 0 && (first.includes(".") || first.includes(":") || first === "localhost");
  if (hasRegistry && (first.split(":")[0] === "localhost" || /^\d+\.\d+\.\d+\.\d+(:\d+)?$/.test(first) || first.startsWith("[")))
    return "Registries are named by public DNS name, not localhost or an IP address.";
  let path = hasRegistry ? name.slice(slash + 1) : name;
  const lastSlash = path.lastIndexOf("/");
  const colon = path.lastIndexOf(":");
  if (colon > lastSlash) {
    const tag = path.slice(colon + 1);
    if (!/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(tag)) return "Tag must be 1-128 letters, digits, '_', '.' or '-'.";
    path = path.slice(0, colon);
  }
  if (!/^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/.test(path))
    return "Repository must be lowercase path components such as org/app.";
  return null;
}

export const RETIRED_ASSET_TYPE_ERROR = "This asset type is retired. AutoInspect covers web application, API, mobile application and network security only.";

export function validateTarget(type: AssetType, target: string): string | null {
  if (isRetiredAssetType(type)) return RETIRED_ASSET_TYPE_ERROR;
  if (!target.trim()) return `${targetSpec[type].label} is required.`;
  if (target.trim().length > 500) return "Target must be at most 500 characters.";
  switch (type) {
    case "domain": return validateDomain(target);
    case "ip_address": return validateIpAddress(target);
    case "network_range": return validateNetworkRange(target);
    case "web_application": return validateHttpUrl(target, "Application URL");
    case "api": return validateHttpUrl(target, "API base URL");
    case "mobile_application": return validateMobileId(target);
    case "container_image": return validateImageReference(target);
  }
}

/** Validate the attribute fields of a type; returns {} when valid. */
export function validateAttributes(type: AssetType, attributes: Record<string, string>): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const field of attributeFields[type]) {
    const value = (attributes[field.key] ?? "").trim();
    if (field.required && !value) { errors[field.key] = `${field.label} is required.`; continue; }
    if (!value) continue;
    if (field.choices && !field.choices.includes(value)) errors[field.key] = `${field.label} must be one of ${field.choices.join(", ")}.`;
    else if (field.key === "spec_url") { const e = validateHttpUrl(value, "Spec URL"); if (e) errors[field.key] = e; }
    else if (field.key === "file_name" && !SAFE_FILE_NAME.test(value)) errors[field.key] = "Build file name must be a plain name ending in .apk or .ipa (no path).";
    else if (field.key === "version" && !VERSION.test(value)) errors[field.key] = "Version contains invalid characters.";
    if (value.length > 500) errors[field.key] = `${field.label} must be at most 500 characters.`;
  }
  return errors;
}

/** The generic shape rules for arbitrary attributes (used by tests and the edit diff). */
export function attributeShapeError(attributes: AssetAttributes): string | null {
  const keys = Object.keys(attributes);
  if (keys.length > 20) return "Attributes may have at most 20 keys.";
  for (const key of keys) {
    if (!ATTR_KEY.test(key)) return "Attribute keys must be snake_case identifiers.";
    if (SECRET_KEY_MARKERS.some((m) => key.toLowerCase().includes(m))) return `Attributes must not contain credentials (key '${key}').`;
    const v = attributes[key];
    if (v !== null && typeof v === "object") return `Attribute '${key}' must be a scalar value.`;
    if (typeof v === "string" && v.length > 500) return `Attribute '${key}' exceeds 500 characters.`;
  }
  if (JSON.stringify(attributes).length > 4096) return "Attributes exceed 4096 bytes.";
  return null;
}

// ---------------------------------------------------------------- form model
export interface AssetFormValues {
  name: string;
  asset_type: AssetType;
  target: string;
  description: string;
  /** Only the per-type keys the form shows; other stored keys are preserved on edit. */
  attributes: Record<string, string>;
  /** Phase 2 completion: contextual-risk inputs; "" = unknown (never assumed safe). */
  criticality?: AssetCriticality | "";
  exposure?: AssetExposure | "";
}

export const CRITICALITY_LABELS: Record<AssetCriticality, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const EXPOSURE_LABELS: Record<AssetExposure, string> = {
  internet_facing: "Internet-facing", internal: "Internal network", isolated: "Isolated / air-gapped",
};
export type AssetFormErrors = Partial<Record<"name" | "asset_type" | "target" | "description", string>> & { attributes?: Record<string, string> };

export const EMPTY_ASSET_FORM: AssetFormValues = { name: "", asset_type: "domain", target: "", description: "", attributes: {} };
export const ASSET_LIMITS = { name: 200, target: 500, description: 10_000 } as const;

export const formFromAsset = (a: Asset): AssetFormValues => ({
  name: a.name, asset_type: a.asset_type, target: a.target, description: a.description ?? "",
  attributes: Object.fromEntries(attributeFields[a.asset_type].map((f) => [f.key, a.attributes[f.key] == null ? "" : String(a.attributes[f.key])])),
  criticality: a.criticality ?? "", exposure: a.exposure ?? "",
});

export function validateAssetForm(values: AssetFormValues): AssetFormErrors {
  const errors: AssetFormErrors = {};
  const name = values.name.trim();
  if (!name) errors.name = "Asset name is required.";
  else if (name.length > ASSET_LIMITS.name) errors.name = `Asset name must be at most ${ASSET_LIMITS.name} characters.`;
  const target = validateTarget(values.asset_type, values.target);
  if (target) errors.target = target;
  if (values.description.length > ASSET_LIMITS.description) errors.description = `Description must be at most ${ASSET_LIMITS.description.toLocaleString()} characters.`;
  const attrs = validateAttributes(values.asset_type, values.attributes);
  if (Object.keys(attrs).length) errors.attributes = attrs;
  return errors;
}

export const hasErrors = (errors: AssetFormErrors): boolean =>
  Boolean(errors.name || errors.asset_type || errors.target || errors.description || (errors.attributes && Object.keys(errors.attributes).length));

/** Attributes object from the form: trimmed, empty strings dropped, merged over `existing` (edit preserves unknown keys). */
export function attributesFromForm(type: AssetType, form: Record<string, string>, existing: AssetAttributes = {}): AssetAttributes {
  const result: AssetAttributes = { ...existing };
  for (const field of attributeFields[type]) {
    const v = (form[field.key] ?? "").trim();
    if (v) result[field.key] = v; else delete result[field.key];
  }
  return result;
}

export function toAssetCreateBody(values: AssetFormValues): AssetCreate {
  if (isRetiredAssetType(values.asset_type)) throw new Error(RETIRED_ASSET_TYPE_ERROR);
  const body: AssetCreate = { name: values.name.trim(), asset_type: values.asset_type, target: values.target.trim() };
  const description = values.description.trim();
  if (description) body.description = description;
  const attributes = attributesFromForm(values.asset_type, values.attributes);
  if (Object.keys(attributes).length) body.attributes = attributes;
  if (values.criticality) body.criticality = values.criticality;
  if (values.exposure) body.exposure = values.exposure;
  return body;
}

const sameAttributes = (a: AssetAttributes, b: AssetAttributes) => JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));
const sortKeys = (o: AssetAttributes) => Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]]));

/** PATCH diff: name/target when changed; description null when cleared; whole attributes object when changed ({} clears). */
export function toAssetUpdateBody(original: Asset, values: AssetFormValues): AssetUpdate {
  const body: AssetUpdate = {};
  const name = values.name.trim();
  if (name !== original.name) body.name = name;
  const target = values.target.trim();
  if (target !== original.target) body.target = target;
  const description = values.description.trim() || null;
  if (description !== (original.description ?? null)) body.description = description;
  const attributes = attributesFromForm(values.asset_type, values.attributes, original.attributes);
  if (!sameAttributes(attributes, original.attributes)) body.attributes = attributes;
  // Context: only real changes are sent; "" back to unknown sends null (the server audits before/after).
  if (values.criticality !== undefined && (values.criticality || null) !== (original.criticality ?? null)) body.criticality = values.criticality || null;
  if (values.exposure !== undefined && (values.exposure || null) !== (original.exposure ?? null)) body.exposure = values.exposure || null;
  return body;
}

// ---------------------------------------------------------------- list helpers
export interface AssetFilters { query: string; type: AssetType | ""; scope: "" | "approved" | "not_approved" }

export function filterAssets(assets: readonly Asset[], filters: AssetFilters): Asset[] {
  const q = filters.query.trim().toLowerCase();
  return assets.filter((a) => {
    if (filters.type && a.asset_type !== filters.type) return false;
    if (filters.scope === "approved" && !a.is_in_scope) return false;
    if (filters.scope === "not_approved" && a.is_in_scope) return false;
    if (!q) return true;
    return [a.name, a.target, a.description, assetTypeLabel[a.asset_type]].some((v) => v?.toLowerCase().includes(q));
  });
}

export const decisionLabel: Record<DecisionReason, string> = {
  approved: "Approved for assessment",
  no_authorization: "No active authorization",
  asset_excluded: "Excluded from scope",
  not_in_scope: "Not included in approved scope",
  asset_type_unsupported: "Asset type not supported by this module",
  target_overlaps_exclusion: "Address overlaps an excluded IP or range",
};

/** Messages by status for asset mutations; 409 is duplicate target on create/update and history on delete. */
export function assetErrorMessage(status: number | null, detail: string | null, action: "create" | "update" | "delete"): string {
  switch (status) {
    case 400: return "The request was not valid. Check the form and try again.";
    case 401: return "Your session has expired. Please sign in again.";
    case 403: return "You do not have permission to manage assets. Only administrators can register, edit or delete them.";
    case 404: return action === "create" ? "The project no longer exists." : "This asset no longer exists. The list will refresh.";
    case 409:
      return action === "delete"
        ? `This asset cannot be deleted because history exists${detail ? `: ${detail.toLowerCase()}.` : "."} Remove it from scope first if it has no scans or findings.`
        : "An asset with this target already exists in this project. Targets are unique per project, ignoring case.";
    case 422: return detail ?? "Some fields are not valid.";
    case null: return "Could not reach the server. Check your connection and try again.";
    default:
      return status >= 500 ? "The server could not complete the request. Please try again later." : (detail ?? `Request failed (${status}).`);
  }
}
