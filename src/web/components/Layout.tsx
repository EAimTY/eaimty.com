/**
 * Retro-terminal application shell with skip link, primary navigation, SPA focus management, and route announcements.
 *
 * # Contracts
 * - Renders a visually hidden-until-focused skip link to `#main-content` (`rel="external"` with explicit focus and scroll handling to bypass `@solidjs/router` click interception) as the first focusable element, followed by `<RouteAnnouncer />`, a left-aligned `<header>`, and `<main>` with no footer.
 * - Primary navigation includes explicit `[Home]`, dynamic standalone pages sorted by `GET /api/pages` (`aria-current="page"` on exact pathname match), and external `[RSS]` (`rel="external"`).
 * - On client-side `location.pathname` changes after initial mount without a URL hash (`window.location.hash.length === 0`), moves focus to `<main tabindex="-1">` with `{ preventScroll: true }` while deferring scroll restoration to `@solidjs/router` v2.
 * - Wraps route content in an `<Errored>` boundary rendering `<DocumentTitle>` and a high-contrast `role="alert"` terminal panel with retry and home actions.
 */

import { useLocation } from "@solidjs/router";
import type { JSX } from "@solidjs/web";
import { createEffect, createMemo, Errored, For, Loading } from "solid-js";
import { pagePath, RSS_PATH } from "../../shared/site.ts";
import { pagesQuery } from "../api.ts";
import { getSiteTitle } from "../site.ts";
import { DocumentTitle, RouteAnnouncer } from "./DocumentTitle.tsx";
import { LoadingIndicator } from "./LoadingIndicator.tsx";

export interface LayoutProps {
  readonly children: JSX.Element;
}

function formatErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  return "An unexpected error occurred while loading this page.";
}

function HeaderNavigation() {
  // Pages are already sorted ascending by weight then issueNumber by GET /api/pages.
  const location = useLocation();
  const pages = createMemo(() => pagesQuery());

  return (
    <For each={pages()} keyed={(page) => page.slug}>
      {(page) => (
        <a
          aria-current={location.pathname === pagePath(page().slug) ? "page" : undefined}
          class="nav-link"
          href={pagePath(page().slug)}
        >
          <span aria-hidden="true">[</span>
          {page().title}
          <span aria-hidden="true">]</span>
        </a>
      )}
    </For>
  );
}

export function Layout(props: LayoutProps) {
  const siteTitle = getSiteTitle();
  const location = useLocation();
  let mainElement: HTMLElement | undefined;

  createEffect(
    () => location.pathname,
    () => {
      if (window.location.hash.length === 0) {
        mainElement?.focus({ preventScroll: true });
      }
    },
    { defer: true },
  );

  return (
    <div class="min-h-dvh bg-bg text-ink">
      {/* biome-ignore lint/a11y/useValidAnchor: WCAG 2.4.1 skip link keeps href="#main-content" for non-JS navigation while onClick explicitly focuses and scrolls mainElement when bypassing @solidjs/router interception. */}
      <a
        class="skip-link"
        href="#main-content"
        lang="en"
        onClick={(event) => {
          event.preventDefault();
          mainElement?.focus();
          mainElement?.scrollIntoView({ block: "start" });
        }}
        rel="external"
      >
        <span aria-hidden="true">[</span>Skip to main content<span aria-hidden="true">]</span>
      </a>

      <RouteAnnouncer />

      <header class="reading-container pt-6 pb-5 sm:pt-8 sm:pb-6">
        <div class="border-b border-border-strong pb-5 space-y-3">
          <a
            class="group -mx-1 inline-flex min-h-9 items-center px-1 font-mono text-lg font-bold tracking-tight text-ink-bright no-underline hover:bg-ink-bright hover:text-bg sm:text-xl"
            href="/"
          >
            <span aria-hidden="true" class="mr-1.5 text-ink-muted group-hover:text-bg">
              $
            </span>
            {siteTitle}
          </a>
          <nav
            aria-label="Primary navigation"
            class="flex flex-wrap items-center gap-x-2 gap-y-1.5 font-mono text-sm"
          >
            <a
              aria-current={location.pathname === "/" ? "page" : undefined}
              class="nav-link"
              href="/"
              lang="en"
            >
              <span aria-hidden="true">[</span>Home<span aria-hidden="true">]</span>
            </a>
            <Errored fallback={null}>
              <Loading fallback={<LoadingIndicator isInline={true} message="Loading..." />}>
                <HeaderNavigation />
              </Loading>
            </Errored>
            <a class="nav-link" href={RSS_PATH} lang="en" rel="external">
              <span aria-hidden="true">[</span>RSS<span aria-hidden="true">]</span>
            </a>
          </nav>
        </div>
      </header>

      <main
        class="reading-container pb-16 pt-6"
        id="main-content"
        ref={(element) => {
          mainElement = element;
        }}
        tabindex="-1"
      >
        <Errored
          fallback={(err, reset) => (
            <>
              <DocumentTitle title={`Error - ${siteTitle}`} />
              <section class="terminal-alert p-5 space-y-4" lang="en" role="alert">
                <div class="space-y-1.5">
                  <h1 class="font-mono text-base font-bold text-danger">
                    <span class="mr-2">[ERROR]</span>Failed to load page
                  </h1>
                  <p class="text-sm text-ink">{formatErrorMessage(err())}</p>
                </div>
                <div class="flex flex-wrap items-center gap-3">
                  <button class="terminal-button" onClick={reset} type="button">
                    <span aria-hidden="true">[</span>Retry<span aria-hidden="true">]</span>
                  </button>
                  <a class="terminal-button" href="/">
                    <span aria-hidden="true">[</span>Back to home<span aria-hidden="true">]</span>
                  </a>
                </div>
              </section>
            </>
          )}
        >
          {props.children}
        </Errored>
      </main>
    </div>
  );
}
