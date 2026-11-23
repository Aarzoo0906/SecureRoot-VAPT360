import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { contrastRatio, cssToken, parseHex, relativeLuminance } from "./contrast.ts";
import { SEVERITY_ORDER, severityFgHex, severityHex, severityStyles, severityTone } from "./severity.ts";

const css = readFileSync(new URL("../index.css", import.meta.url), "utf8");
const token = (name: string) => {
  const v = cssToken(css, name);
  assert.ok(v, `--${name} missing from index.css`);
  return v.toLowerCase();
};
const tokenName = { critical: "critical", high: "high", medium: "medium", low: "low", informational: "info" } as const;

describe("contrast computation", () => {
  it("matches the WCAG reference values", () => {
    assert.deepEqual(parseHex("#fff"), [255, 255, 255]);
    assert.equal(relativeLuminance("#000000"), 0);
    assert.equal(Math.round(contrastRatio("#000000", "#ffffff") * 100) / 100, 21);
    assert.equal(Math.round(contrastRatio("#777777", "#ffffff") * 100) / 100, 4.48);
    assert.equal(contrastRatio("#123456", "#abcdef"), contrastRatio("#abcdef", "#123456"));
    assert.throws(() => parseHex("blue"));
  });
  it("text-dim reaches 4.5:1 on the card surface (and on the page base)", () => {
    const dim = token("color-text-dim");
    const card = token("color-surface-card");
    assert.equal(card, "#111c30");
    assert.ok(contrastRatio(dim, card) >= 4.5, `text-dim ${dim} on card: ${contrastRatio(dim, card).toFixed(2)}`);
    assert.ok(contrastRatio(dim, token("color-surface-base")) >= 4.5);
    assert.ok(contrastRatio(dim, token("color-surface-raised")) >= 4.5);
    assert.ok(contrastRatio(token("color-text-muted"), card) >= 4.5);
  });
  it("severity text colours are readable on cards", () => {
    for (const s of SEVERITY_ORDER) {
      const fg = token(`color-${tokenName[s]}-fg`);
      assert.ok(contrastRatio(fg, token("color-surface-card")) >= 4.5, s);
    }
  });
});

describe("severity colour mapping", () => {
  it("low is not the primary colour and medium is not the warning colour", () => {
    assert.notEqual(token("color-low"), token("color-primary"));
    assert.notEqual(token("color-medium"), token("color-warning"));
    assert.notEqual(severityHex.low, token("color-primary"));
  });
  it("all five severities have distinct fills", () => {
    assert.equal(new Set(Object.values(severityHex)).size, 5);
  });
  it("chart hex values mirror the CSS tokens", () => {
    for (const s of SEVERITY_ORDER) {
      assert.equal(severityHex[s], token(`color-${tokenName[s]}`), s);
      assert.equal(severityFgHex[s], token(`color-${tokenName[s]}-fg`), s);
    }
  });
  it("classes use severity tokens, not raw palette colours", () => {
    for (const s of SEVERITY_ORDER) {
      const t = severityTone[s];
      assert.doesNotMatch(`${t.badge} ${t.bar} ${t.text}`, /(red|orange|amber|yellow|blue|sky|slate)-\d/, s);
      assert.match(t.text, new RegExp(`text-${tokenName[s]}-fg`));
    }
    assert.equal(severityStyles.Low.bar, "bg-low");
    assert.equal(severityStyles.Critical.badge, severityTone.critical.badge);
  });
});
