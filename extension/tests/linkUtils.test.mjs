import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const extRoot = path.resolve(__dirname, "..");

const {
  DEFAULT_API_BASE_URL,
  sanitizeApiBaseUrl,
  extractValidHttpUrls,
  sortScanResults,
  formatVerdictBadge,
  computeBadgeMeta,
} = require("../shared/linkUtils.js");

function readPngDimensions(filePath) {
  const buf = fs.readFileSync(filePath);
  const signature = "89504e470d0a1a0a";
  assert.equal(buf.subarray(0, 8).toString("hex"), signature, `${filePath} must be valid PNG`);
  const ihdrType = buf.subarray(12, 16).toString("ascii");
  assert.equal(ihdrType, "IHDR");
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

test("manifest.json is valid MV3 with matching PNG icons and clean CSP", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(extRoot, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes("activeTab"));
  assert.ok(manifest.permissions.includes("tabs"));
  assert.ok(manifest.permissions.includes("scripting"));
  assert.ok(manifest.permissions.includes("storage"));
  assert.ok(manifest.host_permissions.includes("http://127.0.0.1:8000/*"));

  assert.ok(fs.existsSync(path.join(extRoot, manifest.action.default_popup)));
  assert.ok(fs.existsSync(path.join(extRoot, manifest.background.service_worker)));

  for (const [sizeKey, relPath] of Object.entries(manifest.icons)) {
    const absIcon = path.join(extRoot, relPath);
    assert.ok(fs.existsSync(absIcon), `Missing icon ${relPath}`);
    const dims = readPngDimensions(absIcon);
    const expectedSize = Number(sizeKey);
    assert.equal(dims.width, expectedSize);
    assert.equal(dims.height, expectedSize);
  }
});

test("popup HTML/CSS follow MV3 CSP and dual color-scheme guidelines", () => {
  const html = fs.readFileSync(path.join(extRoot, "popup/popup.html"), "utf8");
  const css = fs.readFileSync(path.join(extRoot, "popup/popup.css"), "utf8");

  assert.match(html, /<meta\s+name="color-scheme"\s+content="light dark"/i);
  assert.doesNotMatch(html, /\son(click|load|submit|change)=/i);
  // Ensure no inline script bodies exist (only src= tags allowed)
  const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.ok(scriptTags.length >= 2);
  for (const [, attrs, body] of scriptTags) {
    assert.match(attrs, /\bsrc=/i);
    assert.equal(body.trim(), "");
  }

  assert.match(css, /color-scheme:\s*light dark;/);
  assert.match(css, /prefers-color-scheme:\s*dark/);
});

test("extractValidHttpUrls filters unsafe schemes, deduplicates, and enforces max limit", () => {
  const urls = extractValidHttpUrls(
    [
      "javascript:alert(1)",
      "mailto:test@example.com",
      "chrome://extensions",
      "#section-1",
      "not a url",
      "https://docs.python.org/",
      "https://docs.python.org/",
      "http://example.com/path?a=1",
      "https://github.com/openai",
    ],
    2
  );
  assert.deepEqual(urls, [
    "https://docs.python.org/",
    "http://example.com/path?a=1",
  ]);
});

test("sortScanResults prioritizes severe threats and descending risk scores", () => {
  const sorted = sortScanResults([
    { url: "https://safe.example.org", status: "ANALYZED", verdict: "NO_KNOWN_THREAT", risk_score: 0 },
    { url: "https://unknown.example.org", status: "ANALYZED", verdict: "UNVERIFIED", risk_score: 12 },
    { url: "https://mid.example.org", status: "ANALYZED", verdict: "SUSPICIOUS", risk_score: 55 },
    { url: "https://bad.example.org", status: "ANALYZED", verdict: "MALICIOUS", risk_score: 92 },
    { url: "http://127.0.0.1/admin", status: "BLOCKED_SSRF", verdict: "MALICIOUS", risk_score: 100 },
  ]);
  assert.deepEqual(
    sorted.map((item) => item.url),
    [
      "http://127.0.0.1/admin",
      "https://bad.example.org",
      "https://mid.example.org",
      "https://unknown.example.org",
      "https://safe.example.org",
    ]
  );
});

test("badge helpers and API URL sanitizer behave deterministically", () => {
  assert.equal(sanitizeApiBaseUrl(""), DEFAULT_API_BASE_URL);
  assert.equal(sanitizeApiBaseUrl("javascript:alert(1)"), DEFAULT_API_BASE_URL);
  assert.equal(sanitizeApiBaseUrl("http://localhost:8000/api/v1/"), "http://localhost:8000/api/v1");

  assert.deepEqual(formatVerdictBadge("MALICIOUS", "ANALYZED"), { label: "Malicious", tone: "danger" });
  assert.deepEqual(formatVerdictBadge(null, "BLOCKED_SSRF"), { label: "Blocked SSRF", tone: "danger" });
  assert.deepEqual(formatVerdictBadge("NO_KNOWN_THREAT", "ANALYZED"), { label: "No Threat", tone: "safe" });

  const dangerBadge = computeBadgeMeta({ malicious_count: 2, suspicious_count: 1, total_links: 5 });
  assert.equal(dangerBadge.text, "2");
  assert.equal(dangerBadge.color, "#dc2626");

  const okBadge = computeBadgeMeta({ malicious_count: 0, suspicious_count: 0, total_links: 4 });
  assert.equal(okBadge.text, "OK");
});
