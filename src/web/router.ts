/**
 * SolidJS Router v2 configuration mirroring the Worker HTML shell routes.
 *
 * # Routing Contracts
 * - Uses `createRouter({ routes, preloadLinks: intentPreload() })` with plain `<a href={...}>` anchors across the app.
 * - Route table mirrors `src/worker/app.ts` in deterministic specificity order:
 *   1. `/` -> `HomePage` (preloads `postsQuery`)
 *   2. `/:year/:slug` -> `PostPage` (preloads `postQuery` when `isValidYear` and `isValidSlug` match without a trailing slash)
 *   3. `/:segment` -> `SegmentPage` (preloads `postsByYearQuery` for 4-digit years or `pageQuery` for valid `isValidPageSlug` values)
 *   4. `*404` -> `NotFoundPage`
 * - Non-SPA links (`/api/comments/auth/login`, `/rss.xml`) carry `rel="external"` so `@solidjs/router` v2 skips click interception, link claims, and hover preloading.
 */

import {
  createRouter,
  defineRoute,
  intentPreload,
  type RouteDefinition,
  type RouterInstance,
} from "@solidjs/router";
import { isValidPageSlug, isValidSlug, isValidYear } from "../shared/site.ts";
import { pageQuery, pagesQuery, postQuery, postsByYearQuery, postsQuery } from "./api.ts";
import { HomePage } from "./pages/HomePage.tsx";
import { NotFoundPage } from "./pages/NotFoundPage.tsx";
import { PostPage } from "./pages/PostPage.tsx";
import { SegmentPage } from "./pages/SegmentPage.tsx";

export const Router: RouterInstance<readonly RouteDefinition[]> = createRouter({
  preload: () => {
    void pagesQuery();
  },
  preloadLinks: intentPreload(),
  routes: [
    defineRoute({
      path: "/",
      component: HomePage,
      preload: () => {
        void postsQuery();
      },
    }),
    defineRoute({
      path: "/:year/:slug",
      component: PostPage,
      preload: ({ params, location }) => {
        if (location.pathname.endsWith("/")) {
          return;
        }
        if (isValidYear(params.year) && isValidSlug(params.slug)) {
          void postQuery(params.year, params.slug);
        }
      },
    }),
    defineRoute({
      path: "/:segment",
      component: SegmentPage,
      preload: ({ params, location }) => {
        if (location.pathname.endsWith("/")) {
          return;
        }
        if (isValidYear(params.segment)) {
          void postsByYearQuery(params.segment);
          return;
        }
        if (isValidPageSlug(params.segment)) {
          void pageQuery(params.segment);
        }
      },
    }),
    defineRoute({
      path: "*404",
      component: NotFoundPage,
    }),
  ],
});
