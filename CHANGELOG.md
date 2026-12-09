# Changelog

## 1.1.1

- Recognize unsafe-url as a valid Referrer-Policy directive.
- Report unsafe-url as a warning because it can disclose full source URLs to other origins.
- Add a regression test for the distinction between an unsafe policy and an unknown value.

## 1.1.0

- Expand CSP, HSTS, clickjacking, cross-origin isolation, and technology-disclosure diagnostics.
- Distinguish report-only CSP from an enforcing policy.
- Include HTTP error status context and validate injected Fetch responses.
- Expand automated edge-case coverage.

## 1.0.0

- Initial zero-dependency HTTP response header audit CLI.
