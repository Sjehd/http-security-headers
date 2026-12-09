const USER_AGENT = "http-security-headers/1.1.1";
const REFERRER_POLICIES = new Set([
  "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin",
  "strict-origin", "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url",
]);

function finding(severity, code, message, recommendation) {
  return { severity, code, message, recommendation };
}

function readHeader(headers, name) {
  return headers.get(name)?.trim() ?? "";
}

function hasFrameAncestors(csp) {
  return /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp);
}

function hasDirective(csp, directive) {
  return new RegExp("(?:^|;)\\s*" + directive + "(?:\\s|;|$)", "i").test(csp);
}

function validReferrerPolicy(value) {
  const directives = value.toLowerCase().split(",").map((part) => part.trim()).filter(Boolean);
  return directives.length > 0 && directives.every((directive) => REFERRER_POLICIES.has(directive));
}

function summarize(findings) {
  return {
    errors: findings.filter((item) => item.severity === "error").length,
    warnings: findings.filter((item) => item.severity === "warning").length,
    info: findings.filter((item) => item.severity === "info").length,
  };
}

export function analyzeHeaders(headers, protocol = "https:") {
  if (!headers || typeof headers.get !== "function") {
    throw new TypeError("headers must implement the Fetch Headers.get() interface.");
  }
  if (!["http:", "https:"].includes(protocol)) throw new TypeError("protocol must be http: or https:");

  const findings = [];
  const csp = readHeader(headers, "content-security-policy");
  const reportOnly = readHeader(headers, "content-security-policy-report-only");
  const hsts = readHeader(headers, "strict-transport-security");
  const contentType = readHeader(headers, "x-content-type-options");
  const referrer = readHeader(headers, "referrer-policy");
  const frameOptions = readHeader(headers, "x-frame-options").toLowerCase();

  if (!csp) {
    findings.push(finding("warning", "CSP_MISSING", "Content-Security-Policy is not set.", reportOnly
      ? "A report-only policy is present, but it does not block violations. Validate it, then deploy an enforcing policy when safe."
      : "Define a policy appropriate for the application. Start with report-only mode and test required resources before enforcing it."));
  } else if (/\bunsafe-inline\b|\bunsafe-eval\b/i.test(csp)) {
    findings.push(finding("info", "CSP_UNSAFE_KEYWORD", "The Content-Security-Policy contains unsafe-inline or unsafe-eval.", "Prefer nonces or hashes for inline scripts and avoid unsafe-eval where possible."));
  }

  if (!contentType) {
    findings.push(finding("warning", "NOSNIFF_MISSING", "X-Content-Type-Options is not set.", "Send X-Content-Type-Options: nosniff."));
  } else if (contentType.toLowerCase() !== "nosniff") {
    findings.push(finding("warning", "NOSNIFF_INVALID", "X-Content-Type-Options is not set to nosniff.", "Set X-Content-Type-Options: nosniff."));
  }

  if (!referrer) {
    findings.push(finding("warning", "REFERRER_POLICY_MISSING", "Referrer-Policy is not set.", "Use strict-origin-when-cross-origin or no-referrer."));
  } else if (!validReferrerPolicy(referrer)) {
    findings.push(finding("warning", "REFERRER_POLICY_UNKNOWN", "The Referrer-Policy value is not recognized.", "Choose a recognized policy such as strict-origin-when-cross-origin or no-referrer."));
  } else if (referrer.toLowerCase().split(",").some((part) => part.trim() === "unsafe-url")) {
    findings.push(finding("warning", "REFERRER_POLICY_UNSAFE_URL", "Referrer-Policy includes unsafe-url, which can disclose the full source URL to other origins.", "Prefer strict-origin-when-cross-origin or no-referrer."));
  }

  const frameProtected = hasFrameAncestors(csp) || ["deny", "sameorigin"].includes(frameOptions);
  if (!frameProtected) {
    findings.push(finding("warning", "CLICKJACKING_PROTECTION_MISSING", "No CSP frame-ancestors directive or restrictive X-Frame-Options header was detected.", "Add frame-ancestors 'none' or an explicit trusted-origin list to Content-Security-Policy."));
  }
  if (frameOptions && !["deny", "sameorigin"].includes(frameOptions)) {
    findings.push(finding("info", "X_FRAME_OPTIONS_UNSUPPORTED", "X-Frame-Options is present but is not DENY or SAMEORIGIN.", "Use CSP frame-ancestors; the ALLOW-FROM value is obsolete and widely unsupported."));
  }

  if (protocol === "https:") {
    if (!hsts) {
      findings.push(finding("warning", "HSTS_MISSING", "Strict-Transport-Security is not set on this HTTPS response.", "After confirming HTTPS works across the site, consider a longer max-age. Add includeSubDomains only when every subdomain supports HTTPS."));
    } else {
      const maxAge = hsts.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i);
      if (!maxAge || Number(maxAge[1]) < 15552000) {
        findings.push(finding("warning", "HSTS_MAX_AGE_SHORT", "HSTS max-age is missing or shorter than 180 days.", "Review whether a longer max-age is appropriate for the domain."));
      }
      if (/preload/i.test(hsts) && !/includeSubDomains/i.test(hsts)) {
        findings.push(finding("warning", "HSTS_PRELOAD_WITHOUT_SUBDOMAINS", "The HSTS preload token is present without includeSubDomains.", "Review current browser preload requirements before requesting preload inclusion."));
      }
    }
  }

  if (!readHeader(headers, "permissions-policy")) {
    findings.push(finding("info", "PERMISSIONS_POLICY_MISSING", "Permissions-Policy is not set.", "Consider restricting browser features such as camera, microphone, and geolocation to origins that need them."));
  }
  if (!readHeader(headers, "cross-origin-opener-policy")) {
    findings.push(finding("info", "COOP_MISSING", "Cross-Origin-Opener-Policy is not set.", "Consider whether same-origin isolation is appropriate before setting a COOP policy."));
  }
  if (!readHeader(headers, "cross-origin-resource-policy")) {
    findings.push(finding("info", "CORP_MISSING", "Cross-Origin-Resource-Policy is not set.", "Consider same-origin or same-site resource isolation where compatible with how resources are shared."));
  }
  if (!readHeader(headers, "cross-origin-embedder-policy")) {
    findings.push(finding("info", "COEP_MISSING", "Cross-Origin-Embedder-Policy is not set.", "Only enable COEP after checking that required cross-origin resources opt in."));
  }
  if (!readHeader(headers, "x-permitted-cross-domain-policies")) {
    findings.push(finding("info", "CROSS_DOMAIN_POLICY_MISSING", "X-Permitted-Cross-Domain-Policies is not set.", "For sites that do not need Adobe cross-domain policy files, consider setting it to none."));
  }

  const server = readHeader(headers, "server");
  const poweredBy = readHeader(headers, "x-powered-by");
  if (server || poweredBy) {
    findings.push(finding("info", "TECHNOLOGY_DISCLOSURE", "The response discloses server technology metadata.", "Consider minimizing unnecessary version and framework disclosure. This is informational, not proof of a vulnerability."));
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

  if (!response || !response.headers || typeof response.headers.get !== "function") {
    throw new TypeError("Fetch implementation returned an invalid response.");
  }

  const finalUrl = response.url || url.href;
  let final;
  try { final = new URL(finalUrl); } catch { throw new TypeError("Fetch implementation returned an invalid final URL."); }
  if (!["http:", "https:"].includes(final.protocol)) throw new TypeError("Final response URL must use HTTP or HTTPS.");

  const findings = analyzeHeaders(response.headers, final.protocol);
  if (response.status >= 400) {
    findings.unshift(finding("info", "HTTP_ERROR_STATUS", "The server returned HTTP " + response.status + ".", "Review the response status separately; header findings do not explain the application error."));
  }

  return {
    requestedUrl: url.href,
    finalUrl: final.href,
    status: response.status,
    findings,
    summary: summarize(findings),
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
