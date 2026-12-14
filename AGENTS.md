# eaimty.com Agent Guidelines

## Architecture & Scope

- Keep pure contracts and protocol logic (`src/shared/`), Cloudflare Worker API/cache/auth/HTML/RSS services (`src/worker/`), and SolidJS v2 browser UI (`src/web/`) strictly separated in their respective layers.
- Maintain runtime isolation enforced by `tsconfig.shared.json` (`lib: ["ESNext"]`, `types: []`), `tsconfig.worker.json` (`.cloudflare/types/index.d.ts`, `types: []`), `tsconfig.web.json` (DOM + `vite/client`, `@solidjs/web` JSX, type-only `AppType` RPC reference to Worker), and `tsconfig.config.json` (root build and test configs, `types: []`).
- Keep `valibot` and `src/shared/schemas.ts` completely out of `src/web/`: browser modules may import runtime helpers only from `src/shared/site.ts` and first-party DTO types via `import type` from `src/shared/types.ts`.
- Preserve public routes, API contracts, and issue-protocol invariants that the request leaves in place.
- Explicit non-goals: no domain redirects (`www.eaimty.com` -> `eaimty.com`) or trailing-slash redirects in Worker code (handled by Cloudflare Dashboard Redirect Rules), no KV/D1/Durable Objects, no Wrangler, and no SolidJS v1 APIs.

## Trust Boundaries & Validation

- Validate once at untrusted external boundaries; trust types and write contracts everywhere inside.
- External untrusted boundaries (validate once with Valibot or narrow predicates, with zero `any` and zero `as`):
  - Inbound HTTP requests: route params, query params, JSON request bodies, `Authorization` headers, and unauthenticated `Cookie` headers before AEAD decryption.
  - Human-authored content: GitHub Issue Markdown frontmatter, duplicate routes/slugs, dual-labeled issues, and browser-rendered Markdown sanitized via DOMPurify.
  - Third-party upstream responses: GitHub GraphQL/REST/OAuth, ACME CA directory/order/authorization/problem/PEM responses, and Cloudflare DNS API responses.
- Internal first-party boundaries (never add Valibot schemas, regexes, length checks, trimming, character scans, or defensive runtime guards):
  - `Cloudflare.Env` bindings declared in `cloudflare.config.ts`: consume site vars (`SITE_*`), URLs, domains, zone IDs, and secrets (`SESSION_SECRET`, `ACME_API_TOKEN`, upstream API tokens, etc.) directly without pre-flight format or length validation; only structural parsing strictly required to consume a value (splitting `GITHUB_REPO` on `/`, stripping `ACME_ACCOUNT_PRIVATE_KEY` PEM framing into DER bytes for Web Crypto `importKey`) is permitted, enforced lazily inside the consuming feature with no extra format or canonical-encoding validation layered on top.
  - Already-validated internal values passed between first-party modules (e.g., parsed `domains` from `acme.ts` into `acme-crypto.ts`, `StoredPost.date` into `rss.ts`, DOMPurify-sanitized DOM into `markdown-enhance.ts`, Worker-injected HTML shell `<meta>` tags into `src/web/`).
  - Same-repo Hono RPC `hc<AppType>` responses, self-written `caches.default` entries and headers (`status`, `X-Cached-At`, JSON payloads versioned by key prefix), post-AEAD authenticated cookie payloads, Web Crypto API return shapes/lengths, and private helper invariants.
  - Confine trusted `JSON.parse` or in-flight map narrowing to a single documented internal helper per boundary, bump cache key or token version prefixes whenever changing a serialized shape, and only narrow compiler-nullable DOM or Web Crypto return types (`null` / `undefined` / `ArrayBuffer`) when TypeScript requires it.

## Engineering Judgment

- Never harden against hypotheticals: when a failure mode is speculative or vanishingly unlikely, name the concrete failure mode, its likelihood, and the defense cost, then pause for a user decision.
- Do not preserve backward compatibility in code; keep schemas, env bindings, and types strict with zero unnecessary optional (`?`) properties (prefer required fields, `T | null`, or discriminated unions).
- Fail fast on violated first-party contracts (e.g., non-200 `/index.html` asset or missing required DOM nodes) and external content integrity violations (invalid Issue frontmatter, duplicate slugs, dual-labeled issues).
- Never contort idiomatic code into verbose workarounds solely to dodge linter rules; if a narrow Biome suppression is genuinely required, document the reason on the narrowest applicable scope.
- Use tilde (`~X.Y.Z`) patch ranges for dependency versions in `package.json` and keep dependencies minimal and current.
- Use English for all code, comments, and documentation. Never add source newlines or wrap string literals or Markdown files solely to limit line length.
- Prefix boolean names with predicates (`is`, `can`, `has`, `should`), prefer unabbreviated names (explicit exceptions: `ctx`, `err`, `src`, `dst`, `id`, `env`, `req`, `res`, `url`), and export symbols with the narrowest visibility possible.

## Testing

- Follow TDD when designing non-trivial logic (not for boilerplate or compiler-guaranteed mechanics). Focus Vitest suites on invariants, security boundaries, edge cases, and failure-prone public contracts using real in-process fixtures.
- Never write trivial boilerplate tests, synthesize compiler-excluded states, test defensive validation on trusted internal boundaries (such as `Cloudflare.Env` vars or already-validated internal arguments), mock first-party domain logic, or test third-party library internals.

## Documentation

- Subsystem contracts, invariants, and error semantics live in top-of-file module doc comments next to the code. Read a subsystem's module doc comments before editing it, and update them alongside any contract or behavioral change.

## Verification

- Always run `./check.sh` after modifying code.
