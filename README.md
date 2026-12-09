# HTTP Security Headers Audit

A zero-dependency Node.js CLI that requests a URL and checks a focused set of HTTP security response headers. It reports missing or weak configurations with actionable recommendations.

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

| Header / control | What is checked |
| --- | --- |
| Content-Security-Policy | Presence and whether frame-ancestors is provided |
| X-Content-Type-Options | Must be nosniff |
| Referrer-Policy | Presence and recognized restrictive values |
| Clickjacking protection | CSP frame-ancestors or restrictive X-Frame-Options |
| Strict-Transport-Security | HTTPS responses only; checks for a meaningful max-age |
| Permissions-Policy | Reports when absent |
| Cross-Origin-Opener-Policy | Reports when absent |

The tool makes one GET request, follows redirects, and audits the final response headers. It does not download or parse the response body, crawl links, exploit vulnerabilities, or modify the target server.

## Exit codes

- 0: no warnings or errors were found by the implemented checks.
- 1: one or more warnings or errors were found.
- 2: invalid input, request failure, or command usage error.

## Security and limitations

This is a focused diagnostic, not a penetration test, compliance certification, or complete security assessment. A header can be present but still be unsuitable for a particular application. Content Security Policy and HSTS settings must be designed and rolled out with knowledge of the site's architecture and subdomains.

Only absolute HTTP and HTTPS URLs are accepted. Embedded URL credentials are rejected. The request uses a timeout and does not execute page scripts.

## Development

    npm test
    npm run check

Tests use Node's built-in test runner and an injected Fetch implementation; no external network is needed.

## License

MIT. See LICENSE.
