import test from "node:test";
import assert from "node:assert/strict";
import { analyzeHeaders, auditUrl, formatReport } from "../src/audit.js";

const headers = (values = {}) => new Headers(values);

test("reports missing security headers on HTTPS", () => {
  const codes = analyzeHeaders(headers(), "https:").map((item) => item.code);
  for (const code of ["CSP_MISSING", "NOSNIFF_MISSING", "REFERRER_POLICY_MISSING", "HSTS_MISSING", "CLICKJACKING_PROTECTION_MISSING"]) {
    assert.ok(codes.includes(code), "expected " + code);
  }
});

test("does not require HSTS on plain HTTP", () => {
  const codes = analyzeHeaders(headers(), "http:").map((item) => item.code);
  assert.ok(!codes.includes("HSTS_MISSING"));
});

test("accepts valid baseline headers and CSP frame protection", () => {
  const findings = analyzeHeaders(headers({
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "permissions-policy": "camera=(), microphone=()",
    "cross-origin-opener-policy": "same-origin"
  }), "https:");
  assert.deepEqual(findings, []);
});

test("accepts X-Frame-Options as clickjacking protection", () => {
  const findings = analyzeHeaders(headers({
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "strict-transport-security": "max-age=31536000"
  }), "https:");
  assert.ok(!findings.some((item) => item.code === "CLICKJACKING_PROTECTION_MISSING"));
});

test("rejects invalid protocols and credential-bearing URLs", async () => {
  await assert.rejects(() => auditUrl("file:///etc/passwd"), /Only http/);
  await assert.rejects(() => auditUrl("https://user:pass@example.com"), /credentials/);
});

test("uses injected fetch and returns a structured report", async () => {
  let requested;
  const report = await auditUrl("https://example.test/path", {
    fetchImpl: async (url, options) => {
      requested = { url: url.href, options };
      return {
        status: 200,
        url: "https://example.test/path",
        headers: headers({
          "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
          "x-content-type-options": "nosniff",
          "referrer-policy": "no-referrer",
          "strict-transport-security": "max-age=31536000"
        })
      };
    }
  });
  assert.equal(requested.url, "https://example.test/path");
  assert.equal(requested.options.method, "GET");
  assert.equal(requested.options.redirect, "follow");
  assert.equal(report.status, 200);
  assert.equal(report.summary.warnings, 0);
  assert.match(formatReport(report), /HTTP Security Headers Audit/);
});

test("validates timeout bounds", async () => {
  await assert.rejects(() => auditUrl("https://example.test", { timeoutMs: 0 }), /timeoutMs/);
  await assert.rejects(() => auditUrl("https://example.test", { timeoutMs: 120001 }), /timeoutMs/);
});
