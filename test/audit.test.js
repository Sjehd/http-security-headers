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
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "x-permitted-cross-domain-policies": "none"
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

test("flags report-only CSP as not enforcing policy", () => {
  const findings = analyzeHeaders(headers({ "content-security-policy-report-only": "default-src 'self'" }));
  const csp = findings.find((item) => item.code === "CSP_MISSING");
  assert.match(csp.recommendation, /does not block violations/);
});

test("flags risky CSP keywords and obsolete frame options", () => {
  const findings = analyzeHeaders(headers({
    "content-security-policy": "default-src 'self' 'unsafe-inline'",
    "x-frame-options": "ALLOW-FROM https://example.test"
  }));
  assert.ok(findings.some((item) => item.code === "CSP_UNSAFE_KEYWORD"));
  assert.ok(findings.some((item) => item.code === "X_FRAME_OPTIONS_UNSUPPORTED"));
});

test("recognizes unsafe-url Referrer-Policy and flags its disclosure risk", () => {
  const findings = analyzeHeaders(headers({ "referrer-policy": "unsafe-url" }), "http:");
  assert.ok(findings.some((item) => item.code === "REFERRER_POLICY_UNSAFE_URL" && item.severity === "warning"));
  assert.ok(!findings.some((item) => item.code === "REFERRER_POLICY_UNKNOWN"));
});

test("reports technology disclosure without echoing version values", () => {
  const findings = analyzeHeaders(headers({ server: "Example/9.9", "x-powered-by": "Framework/4" }));
  const item = findings.find((entry) => entry.code === "TECHNOLOGY_DISCLOSURE");
  assert.ok(item);
  assert.ok(!JSON.stringify(item).includes("9.9"));
});

test("rejects invalid protocol and headers inputs", () => {
  assert.throws(() => analyzeHeaders({}, "https:"), /Headers.get/);
  assert.throws(() => analyzeHeaders(headers(), "ftp:"), /protocol/);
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

test("adds an informational finding for HTTP error status", async () => {
  const report = await auditUrl("https://example.test", {
    fetchImpl: async () => ({ status: 503, url: "https://example.test/", headers: headers() })
  });
  assert.ok(report.findings.some((item) => item.code === "HTTP_ERROR_STATUS"));
});

test("rejects invalid fetch responses and final URL schemes", async () => {
  await assert.rejects(() => auditUrl("https://example.test", { fetchImpl: async () => ({ status: 200 }) }), /invalid response/);
  await assert.rejects(() => auditUrl("https://example.test", {
    fetchImpl: async () => ({ status: 200, url: "ftp://example.test", headers: headers() })
  }), /Final response URL/);
});

test("validates timeout bounds", async () => {
  await assert.rejects(() => auditUrl("https://example.test", { timeoutMs: 0 }), /timeoutMs/);
  await assert.rejects(() => auditUrl("https://example.test", { timeoutMs: 120001 }), /timeoutMs/);
});
