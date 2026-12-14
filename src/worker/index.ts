/**
 * Cloudflare Worker entrypoint exporting the configured Hono application and
 * its RPC type surface.
 *
 * # Contracts
 * - Default export satisfies Cloudflare Workers' `ExportedHandler` contract
 *   via Hono's `fetch` handler without touching request-scoped runtime globals
 *   at module load time.
 * - Re-exports `AppType` so consumers can type Hono RPC clients (`hc<AppType>`)
 *   against the entrypoint or `./app.ts`.
 */

import { type AppType, app } from "./app.ts";

export type { AppType };
export default app;
