# HTTP Security Headers Audit

A zero-dependency Node.js CLI that requests a URL and checks a focused set of HTTP security response headers. It reports missing or potentially weak configurations with actionable recommendations.

## Requirements

- Node.js 20 or newer
- No runtime dependencies

## Run

    node src/cli.js https://example.com
    node src/cli.js https://example.com --json
    node src/cli.js https://example.com --timeout=5000

Install globally after publishing to npm:

    npm install --global http-security-headers
    http-security-headers https://example.com

## Checks

- Content-Security-Policy presence, report-only distinction, and selected risky keywords.
- X-Content-Type-Options must be nosniff.
- Referrer-Policy presence, recognized values, and the unsafe-url disclosure risk.
- Clickjacking protection through CSP frame-ancestors or X-Frame-Options.
- HSTS on HTTPS responses, including a basic max-age check.
- Permissions-Policy, COOP, CORP, COEP, and X-Permitted-Cross-Domain-Policies presence.
- Informational technology-disclosure signal for Server and X-Powered-By.

## Behavior

The tool makes one GET request, follows redirects, and audits the final response headers. It does not download or parse the response body, crawl links, exploit vulnerabilities, or modify the target server. The final HTTP status is included in the report.

## Exit codes

- 0: no warnings or errors were found by the implemented checks.
- 1: one or more warnings or errors were found.
- 2: invalid input, request failure, or command usage error.

## Security and limitations

This is a focused diagnostic, not a penetration test, compliance certification, or complete security assessment. Header presence does not prove a policy is appropriate. CSP and HSTS settings must be designed and rolled out with knowledge of the site's architecture and subdomains.

Only absolute HTTP and HTTPS URLs are accepted. Embedded URL credentials are rejected. The request uses a timeout and does not execute page scripts. Redirects are followed by the Fetch implementation; the report describes the final response, not every redirect hop.

## Development

    npm test
    npm run check

Tests use Node's built-in test runner and an injected Fetch implementation; no external network is needed.

## License

MIT. See LICENSE.
