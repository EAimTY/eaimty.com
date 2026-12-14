# eaimty.com

`eaimty.com` is a personal blog running as a single Cloudflare Worker that unites SolidJS v2 Static Assets, GitHub Issues content and RSS 2.0 generation, AES-256-GCM `HttpOnly` GitHub App comment authentication and proxying, and ACME HTTP-01 challenge responses.

## Repository Layout

- [`src/shared/`](src/shared/) — Pure ECMAScript site metadata and route predicates (`site.ts`), zero-runtime compile-time first-party API DTO types (`types.ts`), external-boundary Valibot schemas (`schemas.ts`), and the GitHub Issue HTML-comment JSON frontmatter protocol (`issue-protocol.ts`).
- [`src/worker/`](src/worker/) — Cloudflare Worker Hono application, edge SWR/TTL caching, GitHub GraphQL/REST/OAuth client, AES-256-GCM session cookies, `HTMLRewriter` shell injection, and RSS 2.0 renderer.
- [`src/web/`](src/web/) — SolidJS v2 SPA, `@solidjs/router` v2 route table with `intentPreload()`, typed Hono RPC client (`hc<AppType>` importing only `src/shared/site.ts` and type-only `src/shared/types.ts`, keeping `valibot` out of the browser bundle), sanitized Markdown renderer, and comment UI.
- [`public/`](public/) — Unprocessed static assets served directly at the edge (`favicon.ico`).
- [`cloudflare.config.ts`](cloudflare.config.ts) — Cloudflare CLI (`cf`) Worker configuration, custom domain, static asset routing, and binding declarations.
- [`vite.config.ts`](vite.config.ts) — Vite build configuration wiring SolidJS, Tailwind CSS v4, and `@cloudflare/vite-plugin`.
- [`check.sh`](check.sh) — Full verification gate covering generated Worker types, Biome lint/format, TypeScript project builds, `cf build`, and Vitest.

Subsystem contracts, trust boundaries, and design invariants live in the module doc comments at the top of core files.

## Architecture & Data Flow

```text
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Cloudflare Redirect Rules: www.eaimty.com -> eaimty.com, strip trailing slashes   │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ Cloudflare Edge (eaimty.com)                                                      │
│   /assets/*, /favicon.ico ──► Static Assets (Worker bypass)                       │
│   /* ───────────────────────► Hono Worker (HTMLRewriter, /api/*, /rss.xml, ACME)  │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ caches.default                                                                    │
│   posts / pages / rss ──► independent SWR pools (300s TTL, 3600s stale window)    │
│   comments:<issue> ─────► strict 60s TTL with write-through invalidation on POST  │
└─────────────────────────────────────────┬─────────────────────────────────────────┘
                                          ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ GitHub GraphQL / REST & OAuth (Issues, Comments, GitHub App authentication)       │
└───────────────────────────────────────────────────────────────────────────────────┘
```

## Configuration

| Binding                    | Kind   | Purpose                                                                                                                                                                                                               |
| -------------------------- | ------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GITHUB_REPO`              | Text   | Target content repository in `<owner>/<name>` form (default `EAimTY/eaimty.com`), split lazily when content or comment routes query GitHub.                                                                           |
| `GITHUB_TOKEN`             | Secret | Server-side GitHub token for reading issues and comments via GraphQL.                                                                                                                                                 |
| `GITHUB_APP_CLIENT_ID`     | Secret | GitHub App OAuth client ID for visitor comment sign-in.                                                                                                                                                               |
| `GITHUB_APP_CLIENT_SECRET` | Secret | GitHub App OAuth client secret for exchanging authorization codes.                                                                                                                                                    |
| `SESSION_SECRET`           | Secret | High-entropy secret (minimum 32 chars, enforced lazily at comment auth time rather than global middleware so content, RSS, and ACME routes stay isolated) used via HKDF-SHA-256 to derive the AES-256-GCM cookie key. |
| `ACME_CHALLENGE_FILENAME`  | Secret | Active `/.well-known/acme-challenge/:token` filename (empty string `""` when inactive).                                                                                                                               |
| `ACME_CHALLENGE_CONTENT`   | Secret | Plaintext ACME HTTP-01 challenge response body (empty string `""` when inactive).                                                                                                                                     |
| `ASSETS`                   | Assets | Cloudflare Static Assets fetcher serving `/index.html` (with `htmlHandling: "none"` so `/index.html` returns `200 OK` directly) and hashed SPA bundles.                                                               |

Two canonicalization redirects are intentionally configured as Cloudflare Dashboard Redirect Rules rather than Worker code: redirecting `www.eaimty.com` to `https://eaimty.com` and stripping trailing slashes from non-root paths.

## Development & Deployment

```bash
# Install dependencies and generate Worker env types
npm install
npx cf workers types

# Run local Worker + Vite dev server, production build, and deployment
npx cf dev
npx cf build
npx cf deploy

# Execute the full verification gate
./check.sh
```
