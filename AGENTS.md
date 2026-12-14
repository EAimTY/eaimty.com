# eaimty.com Agent Guidelines

## Architecture & Scope

- Keep pure contracts and protocol logic (`src/shared/`), Cloudflare Worker API/cache/auth/HTML/RSS services (`src/worker/`), and SolidJS v2 browser UI (`src/web/`) strictly separated in their respective layers.
- Maintain runtime isolation enforced by `tsconfig.shared.json` (`lib: ["ESNext"]`, `types: []`), `tsconfig.worker.json` (`.cloudflare/types/index.d.ts`, `types: []`), `tsconfig.web.json` (DOM + `vite/client`, `@solidjs/web` JSX, type-only `AppType` RPC reference to Worker), and `tsconfig.config.json` (root build and test configs, `types: []`).
- Keep `valibot` and `src/shared/schemas.ts` completely out of `src/web/`: browser modules may import runtime helpers only from `src/shared/site.ts` and first-party DTO types via `import type` from `src/shared/types.ts`.
- Preserve public routes, API contracts, and issue-protocol invariants that the request leaves in place.
- Explicit non-goals: no domain redirects (`www.eaimty.com` -> `eaimty.com`) or trailing-slash redirects in Worker code (handled by Cloudflare Dashboard Redirect Rules), no KV/D1/Durable Objects, no Wrangler, and no SolidJS v1 APIs.

## Engineering Judgment

- Validate once at untrusted external boundaries; trust types and write contracts internally.
- External boundaries (HTTP request bodies/params, unauthenticated cookies before AEAD decrypt, human-authored GitHub Issue Markdown, and third-party GitHub API responses) are validated once with Valibot or narrow predicates, with zero `any` and zero `as` on untrusted inputs.
- Internal/first-party boundaries (`Cloudflare.Env` typed by `cloudflare.config.ts`, same-repo Hono RPC `hc<AppType>` responses, self-written `caches.default` JSON versioned by key prefix, and post-AEAD authenticated cookie payloads) rely on compile-time types and write contracts: never add Valibot re-validation or defensive runtime guards on internal data, and confine trusted `JSON.parse` or in-flight map narrowing to a single documented internal helper per boundary (bumping cache key or token version prefixes whenever changing a serialized shape).
- Never harden against hypotheticals: when a failure mode is speculative or vanishingly unlikely, name the concrete failure mode, its likelihood, and the defense cost, then pause for a user decision.
- Do not preserve backward compatibility in code; keep schemas, env bindings, and types strict with zero unnecessary optional (`?`) properties (prefer required fields, `T | null`, or discriminated unions).
- Fail fast on violated first-party contracts, invalid Issue frontmatter, duplicate slugs, dual-labeled issues, or invalid/missing bindings when consumed by a feature (enforce feature-specific invariants lazily so unrelated routes stay isolated).
- Never contort idiomatic code into verbose workarounds solely to dodge linter rules; if a narrow Biome suppression is genuinely required, document the reason on the narrowest applicable scope.
- Use tilde (`~X.Y.Z`) patch ranges for dependency versions in `package.json` and keep dependencies minimal and current.
- Use English for all code, comments, and documentation. Never add source newlines or wrap string literals or Markdown files solely to limit line length.
- Prefix boolean names with predicates (`is`, `can`, `has`, `should`), prefer unabbreviated names (explicit exceptions: `ctx`, `err`, `src`, `dst`, `id`, `env`, `req`, `res`, `url`), and export symbols with the narrowest visibility possible.

## Testing

- Follow TDD when designing non-trivial logic (not for boilerplate or compiler-guaranteed mechanics). Focus Vitest suites on invariants, security boundaries, edge cases, and failure-prone public contracts using real in-process fixtures.
- Never write trivial boilerplate tests, synthesize compiler-excluded states, mock first-party domain logic, or test third-party library internals.

## Documentation

- Subsystem contracts, invariants, and error semantics live in top-of-file module doc comments next to the code. Read a subsystem's module doc comments before editing it, and update them alongside any contract or behavioral change.

## Verification

- Always run `./check.sh` after modifying code.
