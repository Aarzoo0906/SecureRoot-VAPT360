import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EMPTY_ASSET_FORM, assetErrorMessage, attributeShapeError, filterAssets, formFromAsset, isIPv4, isIPv6, toAssetCreateBody,
  toAssetUpdateBody, validateAssetForm, validateAttributes, validateCloudAccount, validateDomain, validateHttpUrl, validateIpAddress,
  validateMobileId, validateNetworkRange, validateTarget,
} from "./assets.ts";

const ok = (v: string | null) => assert.equal(v, null, v ?? "");
const bad = (v: string | null) => assert.ok(v, "expected an error");

describe("domain", () => {
  it("accepts hostnames (mirrors backend tests)", () => { for (const d of ["shop.example.com", "EXAMPLE.com.", "a-b.example.co.uk", "xn--bcher-kva.example"]) ok(validateDomain(d)); });
  it("rejects schemes, paths, ports, wildcards, single labels, numeric TLDs", () => {
    for (const d of ["https://shop.example.com", "shop.example.com/x", "shop.example.com:443", "*.example.com", "localhost", "1.2.3.4", "-bad.example.com", "a..b"]) bad(validateDomain(d));
  });
});

describe("ip address", () => {
  it("IPv4", () => { assert.ok(isIPv4("203.0.113.7")); assert.ok(isIPv4("0.0.0.0")); for (const b of ["256.1.1.1", "1.2.3", "01.2.3.4", "1.2.3.4.5", "a.b.c.d"]) assert.ok(!isIPv4(b), b); });
  it("IPv6", () => {
    for (const g of ["2001:db8::1", "::1", "::", "fe80::1%", "2001:db8:0:0:0:0:2:1", "::ffff:192.0.2.128", "2001:db8::192.0.2.1"].filter((x) => !x.includes("%"))) assert.ok(isIPv6(g), g);
    for (const b of ["2001:db8:::1", "2001:db8::1::2", "12345::1", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "::ffff:999.0.2.1", "gggg::1"]) assert.ok(!isIPv6(b), b);
  });
  it("validateIpAddress", () => { ok(validateIpAddress(" 10.0.0.1 ")); ok(validateIpAddress("2001:db8::1")); bad(validateIpAddress("10.0.0.0/8")); bad(validateIpAddress("example.com")); });
});

describe("network range", () => {
  it("accepts CIDRs with host bits zero", () => { for (const c of ["10.0.0.0/24", "192.168.1.0/24", "0.0.0.0/0", "203.0.113.7/32", "2001:db8::/32", "2001:db8:1::/48"]) ok(validateNetworkRange(c)); });
  it("rejects missing prefix, host bits set, bad prefix", () => { for (const c of ["10.0.0.0", "10.0.0.1/24", "10.0.0.0/33", "10.0.0.0/24/x", "2001:db8::1/64", "2001:db8::/129", "example.com/24"]) bad(validateNetworkRange(c)); });
});

describe("http url", () => {
  it("accepts http(s) with a host", () => { for (const u of ["https://shop.example.com", "http://10.0.0.5:8080/app", "https://api.example.com/v2?x=1"]) ok(validateHttpUrl(u)); });
  it("rejects other schemes, credentials, fragments, whitespace, no host", () => { for (const u of ["ftp://x.example.com", "https://user:pw@x.example.com", "https://x.example.com/#frag", "https://x.example.com/a b", "https://", "shop.example.com"]) bad(validateHttpUrl(u)); });
});

describe("mobile and cloud", () => {
  it("mobile ids are reverse-DNS", () => { ok(validateMobileId("com.example.app")); ok(validateMobileId("com.example.my_app2")); for (const b of ["app", "com.1bad.app", "com.example.", "com/example"]) bad(validateMobileId(b)); });
  it("cloud account per provider", () => {
    ok(validateCloudAccount("123456789012", "aws")); bad(validateCloudAccount("12345", "aws"));
    ok(validateCloudAccount("3F2504E0-4F89-11D3-9A0C-0305E82C3301", "azure")); bad(validateCloudAccount("not-a-guid", "azure"));
    ok(validateCloudAccount("my-project-123", "gcp")); bad(validateCloudAccount("My_Project", "gcp")); bad(validateCloudAccount("abc", "gcp"));
    bad(validateCloudAccount("123456789012", ""));
  });
});

describe("validateTarget / attributes per type", () => {
  it("dispatches by type and requires a value", () => {
    bad(validateTarget("domain", "", {}));
    ok(validateTarget("domain", "shop.example.com", {}));
    ok(validateTarget("ip_address", "10.0.0.1", {}));
    ok(validateTarget("network_range", "10.0.0.0/24", {}));
    ok(validateTarget("web_application", "https://shop.example.com/app", {}));
    ok(validateTarget("api", "https://api.example.com", {}));
    ok(validateTarget("mobile_application", "com.example.app", {}));
    ok(validateTarget("cloud_account", "123456789012", { provider: "aws" }));
    bad(validateTarget("cloud_account", "123456789012", {}));
    bad(validateTarget("domain", "x".repeat(501), {}));
  });
  it("attribute rules: required choices, spec_url, file_name, version, region", () => {
    assert.deepEqual(validateAttributes("domain", {}), {});
    assert.ok(validateAttributes("mobile_application", {}).platform);
    assert.ok(validateAttributes("mobile_application", { platform: "windows" }).platform);
    assert.deepEqual(validateAttributes("mobile_application", { platform: "android", file_name: "app-release.apk", version: "1.4.2" }), {});
    assert.ok(validateAttributes("mobile_application", { platform: "ios", file_name: "../evil.ipa" }).file_name);
    assert.ok(validateAttributes("mobile_application", { platform: "ios", version: "1.0 beta" }).version);
    assert.ok(validateAttributes("cloud_account", {}).provider);
    assert.ok(validateAttributes("cloud_account", { provider: "aws", region: "AP SOUTH" }).region);
    assert.ok(validateAttributes("api", { spec_url: "ftp://x" }).spec_url);
    assert.deepEqual(validateAttributes("api", { spec_url: "https://api.example.com/openapi.json" }), {});
  });
  it("attribute shape: key format, credentials, scalars, limits", () => {
    ok(attributeShapeError({ provider: "aws", region: "ap-south-1" }));
    bad(attributeShapeError({ "Bad-Key": "x" }));
    bad(attributeShapeError({ api_key: "x" }));
    bad(attributeShapeError({ nested: { a: 1 } as unknown as string }));
    bad(attributeShapeError({ long: "x".repeat(501) }));
    bad(attributeShapeError(Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`k${i}`, "v"]))));
  });
});

describe("form model", () => {
  const asset = { id: "a1", project_id: "p1", name: "Shop", asset_type: "cloud_account" as const, target: "123456789012", description: null,
    attributes: { provider: "aws", region: "ap-south-1", custom_tag: "x" }, is_in_scope: false, created_at: "", updated_at: "" };
  it("validateAssetForm collects name, target and attribute errors", () => {
    const e = validateAssetForm(EMPTY_ASSET_FORM);
    assert.ok(e.name && e.target);
    const e2 = validateAssetForm({ ...EMPTY_ASSET_FORM, name: "x", asset_type: "cloud_account", target: "123", attributes: {} });
    assert.ok(e2.target && e2.attributes?.provider);
    assert.deepEqual(validateAssetForm({ ...EMPTY_ASSET_FORM, name: "x", target: "shop.example.com" }), {});
  });
  it("create body omits empty description/attributes and never includes project or scope", () => {
    assert.deepEqual(toAssetCreateBody({ ...EMPTY_ASSET_FORM, name: " Shop ", target: " shop.example.com " }), { name: "Shop", asset_type: "domain", target: "shop.example.com" });
    const b = toAssetCreateBody({ ...EMPTY_ASSET_FORM, name: "Cloud", asset_type: "cloud_account", target: "123456789012", attributes: { provider: "aws", region: "" } });
    assert.deepEqual(b.attributes, { provider: "aws" });
  });
  it("formFromAsset shows only the per-type keys; update preserves unknown keys and diffs", () => {
    const form = formFromAsset(asset);
    assert.deepEqual(form.attributes, { provider: "aws", region: "ap-south-1" });
    assert.deepEqual(toAssetUpdateBody(asset, form), {});
    const body = toAssetUpdateBody(asset, { ...form, name: "Shop Prod", attributes: { ...form.attributes, region: "" }, description: "main account" });
    assert.deepEqual(body, { name: "Shop Prod", description: "main account", attributes: { provider: "aws", custom_tag: "x" } });
  });
});

describe("list and errors", () => {
  const a = { id: "1", project_id: "p", name: "Shop", asset_type: "domain" as const, target: "shop.example.com", description: "storefront", attributes: {}, is_in_scope: true, created_at: "", updated_at: "" };
  const b = { ...a, id: "2", name: "Range", asset_type: "network_range" as const, target: "10.0.0.0/24", description: null, is_in_scope: false };
  it("filters by query, type and scope", () => {
    assert.deepEqual(filterAssets([a, b], { query: "store", type: "", scope: "" }).map((x) => x.id), ["1"]);
    assert.deepEqual(filterAssets([a, b], { query: "10.0", type: "", scope: "" }).map((x) => x.id), ["2"]);
    assert.deepEqual(filterAssets([a, b], { query: "", type: "network_range", scope: "" }).map((x) => x.id), ["2"]);
    assert.deepEqual(filterAssets([a, b], { query: "", type: "", scope: "approved" }).map((x) => x.id), ["1"]);
    assert.deepEqual(filterAssets([a, b], { query: "", type: "", scope: "not_approved" }).map((x) => x.id), ["2"]);
  });
  it("maps errors: duplicate target, delete history, 5xx without server text", () => {
    assert.match(assetErrorMessage(409, "An asset with this target already exists in this project", "create"), /already exists/);
    assert.match(assetErrorMessage(409, "Asset has 1 scan job(s), 2 finding(s) and 0 scope entries; it cannot be deleted while assessment history or authorization history exists", "delete"), /cannot be deleted.*1 scan job/);
    assert.ok(!assetErrorMessage(500, "psycopg.OperationalError", "update").includes("psycopg"));
    for (const s of [400, 401, 403, 404, 422, null]) assert.ok(assetErrorMessage(s, null, "create").length > 10, String(s));
  });
});
