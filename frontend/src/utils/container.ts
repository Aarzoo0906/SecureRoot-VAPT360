/**
 * Pure helpers for the container pages (Phase 3); run under `node --test`. Mirrors of backend rules are marked;
 * the backend always re-validates.
 */
import type { ImageScanResult, ImageSummary, RegistryInput, RegistryStatus } from "../services/container.ts";

/** Tabs of the image detail view (`#/container-images/<asset_id>/<tab>`). */
export const IMAGE_TABS = ["overview", "vulnerabilities", "history", "digests"] as const;
export type ImageTab = (typeof IMAGE_TABS)[number];
export const imageTab = (section: string | undefined): ImageTab =>
  (IMAGE_TABS as readonly string[]).includes(section ?? "") ? (section as ImageTab) : "overview";

/** A credential REFERENCE (name of an operator secret file), never the credential (credentials.py CREDENTIAL_REF). */
export const CREDENTIAL_REF = /^[a-z0-9][a-z0-9_-]{0,63}$/;

const LABEL = "(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)";
const HOST = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);
const PRIVATE_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home", ".arpa", ".corp", ".intranet"];
const DOCKER_HUB_ALIASES = new Set(["docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"]);

/** reference.py normalise_registry: lowercase DNS name with optional port; Docker Hub aliases fold to docker.io. */
export function normaliseRegistryHost(value: string): string | null {
  const host = value.trim().toLowerCase();
  const [name, port, extra] = host.split(":");
  if (extra !== undefined) return null;
  if (DOCKER_HUB_ALIASES.has(name) && port === undefined) return "docker.io";
  if (port !== undefined && (!/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535)) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(name) || name.startsWith("[") || name === "localhost") return null;
  if (PRIVATE_SUFFIXES.some((s) => name.endsWith(s)) || !HOST.test(name) || name.length > 253) return null;
  return port !== undefined ? `${name}:${port}` : name;
}

export const REGISTRY_STATUS_LABEL: Record<RegistryStatus, string> = {
  ok: "Registry allowed",
  not_registered: "Registry not registered",
  disabled: "Registry disabled",
  not_allowed_by_operator: "Not on operator allowlist",
  invalid_reference: "Invalid reference",
};

export const REGISTRY_STATUS_HINT: Record<RegistryStatus, string> = {
  ok: "The organisation has registered and enabled this registry, and the operator allows it.",
  not_registered: "An organisation admin must register this registry (Container Security > Registries) before it can be scanned.",
  disabled: "The registry is registered but disabled; an organisation admin can enable it.",
  not_allowed_by_operator: "The platform operator has not allowed this registry (CONTAINER_REGISTRY_ALLOWLIST).",
  invalid_reference: "The asset's image reference cannot be parsed; edit the asset.",
};

/** Fixed registry API codes (container/service.py, routes.py) → messages; unknown codes fall back, never raw text. */
export const REGISTRY_ERROR_MESSAGE: Record<string, string> = {
  registry_not_allowed_by_operator: "The platform operator has not allowed this registry host. Ask the operator to add it to the allowlist.",
  registry_already_registered: "This registry host is already registered for your organisation.",
  registry_not_found: "The registry no longer exists or belongs to another organisation.",
  credential_ref_required: "Operator-managed secret authentication needs a secret name.",
  "invalid registry host": "Enter a public registry host name such as ghcr.io or registry.example.com:5000.",
  "invalid credential reference": "The secret name may use lower-case letters, digits, '-' and '_' only.",
  "invalid name": "Enter a name of 1 to 100 characters.",
};

export function registryErrorMessage(code: string | null | undefined, fallback: string): string {
  return (code && REGISTRY_ERROR_MESSAGE[code]) || fallback;
}

/** Fixed pull and credential codes the worker stores in a failed job's sanitised message (registry_client.py). */
export const PULL_ERROR_HINT: Record<string, string> = {
  authentication_required: "The registry requires credentials; set the registry to an operator-managed secret.",
  authentication_failed: "The registry refused the credential (wrong, expired or revoked). The operator must replace the secret file.",
  access_denied: "The credential has no pull access to this repository.",
  credential_registry_mismatch: "The secret was issued for a different registry host.",
  registry_secrets_not_configured: "The operator has not configured registry secrets on the scanner worker.",
  image_not_found: "The registry has no such image, tag or digest.",
  registry_rate_limited: "The registry rate limit was reached; retry later.",
  registry_timeout: "The registry did not answer in time.",
  registry_unreachable: "The registry could not be reached through the scanner egress proxy.",
  destination_refused: "The registry redirected to a host that is not allowed.",
  egress_proxy_not_configured: "The scanner egress proxy is not configured; images are never pulled without it.",
};

/** The hint for the first known code found in a sanitised job message, or null. */
export function pullErrorHint(message: string | null | undefined): string | null {
  if (!message) return null;
  const code = Object.keys(PULL_ERROR_HINT).find((c) => new RegExp(`\\b${c}\\b`).test(message));
  return code ? PULL_ERROR_HINT[code] : null;
}

export const IMPORT_STATUS_LABEL ={ pending: "SBOM not imported", imported: "SBOM imported", failed: "Import failed" } as const;

/** "sha256:abcdef…" shortened for tables; the full value stays available in titles and copy buttons. */
export const shortDigest = (digest: string | null | undefined, length = 12): string =>
  digest ? (digest.startsWith("sha256:") ? `sha256:${digest.slice(7, 7 + length)}` : digest.slice(0, length)) : "—";

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) return "—";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${unit === 0 ? value : value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

export type ImageState = "never_scanned" | "scanning" | "scan_failed" | "import_pending" | "import_failed" | "ready";

/** One state per image row, from its latest job and latest scan result. */
export function imageState(image: Pick<ImageSummary, "latest_job" | "latest_result">): ImageState {
  const job = image.latest_job;
  const result = image.latest_result;
  if (job && (job.status === "queued" || job.status === "running")) return "scanning";
  if (job && (job.status === "failed" || job.status === "cancelled") && (!result || new Date(job.created_at) > new Date(result.created_at)))
    return "scan_failed";
  if (!result) return "never_scanned";
  if (result.import_status === "pending") return "import_pending";
  if (result.import_status === "failed") return "import_failed";
  return "ready";
}

export const IMAGE_STATE_LABEL: Record<ImageState, string> = {
  never_scanned: "Not scanned", scanning: "Scanning", scan_failed: "Scan failed", import_pending: "Import pending",
  import_failed: "SBOM import failed", ready: "Analysed",
};

/** Whether the "Import SBOM" action applies to a result (pending only; imports are idempotent server-side). */
export const canImport = (result: ImageScanResult | null | undefined): boolean => result?.import_status === "pending";

/** A tag drift note for a result row (pinned digests never drift). */
export const driftNote = (result: ImageScanResult): string | null =>
  result.digest_changed ? `Tag ${result.tag ?? ""} now resolves to a different digest than the previous scan.`.replace("  ", " ") : null;

/** File name for a downloaded export when the server's Content-Disposition is not readable. */
export const exportFileName = (digest: string | null, format: "csv" | "json" | "pdf"): string =>
  format === "pdf" ? `AutoInspect-Image-Report-${digest ? digest.slice(7, 19) : "unscanned"}.pdf`
                   : `image-vulnerabilities-${digest ? digest.slice(7, 19) : "unknown"}.${format}`;

/** Client-side checks of the registry form (the backend re-validates). */
export function validateRegistryForm(values: RegistryInput, editing: boolean): Record<string, string> {
  const errors: Record<string, string> = {};
  if (!values.name.trim()) errors.name = "Name is required.";
  else if (values.name.trim().length > 100) errors.name = "Name must be at most 100 characters.";
  if (!editing && normaliseRegistryHost(values.host) === null)
    errors.host = "Enter a public registry name such as ghcr.io or registry.example.com:5000 (no scheme, IP address or localhost).";
  if (values.auth_mode === "secret_ref" && !CREDENTIAL_REF.test(values.credential_ref ?? ""))
    errors.credential_ref = "Enter the NAME of the operator's secret (a-z, 0-9, '_' or '-'), never the password or token.";
  return errors;
}

/** filename="..." from a Content-Disposition header, restricted to a safe character set. */
export function filenameFromDisposition(header: string | null): string | null {
  const match = header?.match(/filename="([A-Za-z0-9._-]{1,120})"/);
  return match ? match[1] : null;
}
