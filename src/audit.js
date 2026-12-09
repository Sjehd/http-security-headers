const USER_AGENT = "http-security-headers/1.0.0";

function finding(severity, code, message, recommendation) {
  return { severity, code, message, recommendation };
}

function readHeader(headers, name) {
  return headers.get(name)?.trim() ?? "";
}

function hasFrameAncestors(csp) {
  return /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp);
}

function validReferrerPolicy(value) {
  const allowed = new Set([
    "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin",
    "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin",
  ]);
  const directives = value.toLowerCase().split(",").map((part) => part.trim()).filter(Boolean);
  return directives.length > 0 && directives.every((directive) => allowed.has(directive));
}

export function analyzeHeaders(headers, protocol = "https:") {
  const findings = [];
  const csp = readHeader(headers, "content-security-policy");
  const hsts = readHeader(headers, "strict-transport-security");
  const contentType = readHeader(headers, "x-content-type-options");
  const referrer = readHeader(headers, "referrer-policy");
  const frameOptions = readHeader(headers, "x-frame-options");

  if (!csp) {
    findings.push(finding("warning", "CSP_MISSING", "Content-Security-Policy is not set.", "Define a policy appropriate for the application. Start with report-only mode and test required resources before enforcing it."));
  }

  if (!contentType) {
    findings.push(finding("warning", "NOSNIFF_MISSING", "X-Content-Type-Options is not set.", "Send X-Content-Type-Options: nosniff."));
  } else if (contentType.toLowerCase() !== "nosniff") {
    findings.push(finding("warning", "NOSNIFF_INVALID", "X-Content-Type-Options is not set to nosniff.", "Set X-Content-Type-Options: nosniff."));
  }

  if (!referrer) {
    findings.push(finding("warning", "REFERRER_POLICY_MISSING", "Referrer-Policy is not set.", "Use a policy such as strict-origin-when-cross-origin or no-referrer."));
  } else if (!validReferrerPolicy(referrer)) {
    findings.push(finding("warning", "REFERRER_POLICY_WEAK_OR_UNKNOWN", "The Referrer-Policy value " + JSON.stringify(referrer) + " is not recognized as a restrictive policy.", "Choose a recognized policy such as strict-origin-when-cross-origin or no-referrer."));
  }

  const hasFrameProtection = hasFrameAncestors(csp) || ["deny", "sameorigin"].includes(frameOptions.toLowerCase());
  if (!hasFrameProtection) {
    findings.push(finding("warning", "CLICKJACKING_PROTECTION_MISSING", "No CSP frame-ancestors directive or restrictive X-Frame-Options header was detected.", "Add frame-ancestors 'none' or an explicit trusted-origin list to Content-Security-Policy."));
  }

  if (protocol === "https:") {
    if (!hsts) {
      findings.push(finding("warning", "HSTS_MISSING", "Strict-Transport-Security is not set on this HTTPS response.", "After confirming HTTPS works across the site, consider Strict-Transport-Security: max-age=31536000; includeSubDomains."));
    } else {
      const maxAge = hsts.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i);
      if (!maxAge || Number(maxAge[1]) < 15552000) {
        findings.push(finding("warning", "HSTS_MAX_AGE_SHORT", "HSTS max-age is missing or shorter than 180 days.", "Review whether a longer max-age is appropriate for the domain."));
      }
    }
  }

  if (!readHeader(headers, "permissions-policy")) {
    findings.push(finding("info", "PERMISSIONS_POLICY_MISSING", "Permissions-Policy is not set.", "Consider restricting browser features such as camera, microphone, and geolocation to origins that need them."));
  }
  if (!readHeader(headers, "cross-origin-opener-policy")) {
    findings.push(finding("info", "COOP_MISSING", "Cross-Origin-Opener-Policy is not set.", "Consider whether same-origin isolation is appropriate before setting a COOP policy."));
  }

  return findings;
}

export async function auditUrl(input, options = {}) {
  const timeoutMs = options.timeoutMs ?? 10000;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  if (typeof fetchImpl !== "function") throw new TypeError("A Fetch API implementation is required.");
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000) {
    throw new RangeError("timeoutMs must be an integer between 1 and 120000.");
  }

  let url;
  try {
    url = new URL(input);
  } catch {
    throw new TypeError("Enter a valid absolute URL, including https:// or http://.");
  }

  if (!["http:", "https:"].includes(url.protocol)) throw new TypeError("Only http:// and https:// URLs are supported.");
  if (url.username || url.password) throw new TypeError("URLs containing embedded credentials are not supported.");

  const response = await fetchImpl(url, {
    method: "GET",
    redirect: "follow",
    headers: { "user-agent": USER_AGENT, accept: "*/*" },
    signal: AbortSignal.timeout(timeoutMs),
  });

  const finalUrl = response.url || url.href;
  const findings = analyzeHeaders(response.headers, new URL(finalUrl).protocol);
  return {
    requestedUrl: url.href,
    finalUrl,
    status: response.status,
    findings,
    summary: {
      errors: findings.filter((item) => item.severity === "error").length,
      warnings: findings.filter((item) => item.severity === "warning").length,
      info: findings.filter((item) => item.severity === "info").length,
    },
  };
}

export function formatReport(report) {
  const lines = ["HTTP Security Headers Audit", report.finalUrl, "HTTP status: " + report.status, ""];
  if (report.findings.length === 0) {
    lines.push("No missing or recognized weak headers were detected by these checks.");
  } else {
    for (const item of report.findings) {
      lines.push("[" + item.severity.toUpperCase() + "] " + item.code + ": " + item.message);
      lines.push("  Recommendation: " + item.recommendation);
    }
  }
  lines.push("", "Summary: " + report.summary.errors + " error(s), " + report.summary.warnings + " warning(s), " + report.summary.info + " informational finding(s).", "This is a focused header check, not a complete security assessment.");
  return lines.join("\n");
}
