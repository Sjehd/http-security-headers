# Contributing

Thanks for helping improve HTTP Security Headers Audit.

## Before opening a pull request

1. Open an issue for substantial changes so the scope can be discussed.
2. Keep the runtime dependency-free unless a dependency is clearly justified.
3. Add or update focused tests for behavior changes.
4. Run npm test and npm run check.
5. Explain security-related trade-offs in the pull request.

## Scope

The project focuses on inspecting response headers. It is not intended to become a crawler, exploit framework, or compliance certification tool.

Do not submit changes that silently weaken validation or describe a header check as proof that a site is secure.
