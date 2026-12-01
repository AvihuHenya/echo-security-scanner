# Project Context
- Goal: Backend service that scans 10 Docker images every 15 minutes using Trivy CLI, stores CVE findings in PostgreSQL, and exposes 5 REST GET endpoints.
- Stack: Node.js 22, TypeScript (strict), Express 5, PostgreSQL (`pg` + SQL migrations), Zod, Trivy CLI, Docker Compose.

## Verification Commands
- Typecheck: `npm run typecheck`
- Tests: `npm test`

## Module Boundaries
- `src/api/`: Express routes, Zod input validation, error middleware. No SQL queries or Trivy execution.
- `src/scanner/`: 15-minute scheduler, Trivy CLI runner, concurrency limiter, and a pure (no I/O) Trivy JSON parser.
- `src/db/`: PostgreSQL pool, SQL migrations, transactional writes, and API read queries.
- `src/index.ts`: App wiring and graceful shutdown.

## Code Conventions & Scope
- Strict TypeScript: no `any`, unsafe `as` assertions, or `@ts-ignore`; validate Trivy JSON output and HTTP inputs with Zod.
- Simplicity: no ORMs, no repository interfaces, no message queues, no speculative abstractions, and no comments narrating obvious code (keep brief "why" comments only for non-obvious constraints).
- Non-Goals: no auth, no UI, and no endpoints beyond the 5 required GET routes.