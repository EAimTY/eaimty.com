import { useLocation } from "@solidjs/router";
import type { JSX } from "@solidjs/web";
import { createMemo, Errored, For, isPending, Loading } from "solid-js";
import { pagePath, RSS_PATH, SITE_TITLE } from "../../shared/site.ts";
import { pagesQuery } from "../api.ts";

export interface LayoutProps {
  readonly children: JSX.Element;
}

function formatErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  return "An unexpected error occurred while loading this page.";
}

function NavSkeleton() {
  return (
    <span aria-hidden="true" class="inline-flex items-center gap-4">
      <span class="skeleton-line h-3.5 w-12" />
      <span class="skeleton-line h-3.5 w-14" />
    </span>
  );
}

function HeaderNavigation() {
  // Pages are already sorted ascending by weight then issueNumber by GET /api/pages.
  const pages = createMemo(() => pagesQuery());

  return (
    <For each={pages()} keyed={(page) => page.slug}>
      {(page) => (
        <a
          class="text-ink-muted hover:text-ink-bright aria-[current=page]:text-ink-bright aria-[current=page]:underline"
          href={pagePath(page().slug)}
        >
          {page().title}
        </a>
      )}
    </For>
  );
}

export function Layout(props: LayoutProps) {
  const location = useLocation();
  const isRoutePending = createMemo(() => isPending(() => location.pathname));

  return (
    <div class="min-h-dvh bg-bg text-ink">
      <header class="reading-container pt-8 pb-6 sm:pt-10 sm:pb-8">
        <div class="flex flex-col items-center gap-3 border-b border-border pb-6 text-center">
          <a
            class="text-xl font-bold tracking-tight text-ink-bright hover:text-ink-bright hover:underline sm:text-2xl"
            href="/"
          >
            {SITE_TITLE}
          </a>
          <nav
            aria-label="Primary navigation"
            class="flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-sm"
          >
            <Errored fallback={null}>
              <Loading fallback={<NavSkeleton />}>
                <HeaderNavigation />
              </Loading>
            </Errored>
            <a
              class="font-mono text-xs uppercase tracking-wider text-ink-muted hover:text-ink-bright"
              href={RSS_PATH}
              rel="external"
            >
              RSS
            </a>
          </nav>
        </div>
      </header>

      <main
        class={[
          "reading-container pb-16 pt-2 transition-opacity duration-150",
          { "opacity-70": isRoutePending() },
        ]}
      >
        <Errored
          fallback={(err, reset) => (
            <section
              class="rounded-[3px] border border-danger/60 bg-surface p-5 space-y-4"
              role="alert"
            >
              <div class="space-y-1.5">
                <h1 class="font-mono text-base font-semibold text-danger">Error</h1>
                <p class="text-sm text-ink">{formatErrorMessage(err())}</p>
              </div>
              <div class="flex flex-wrap items-center gap-3">
                <button
                  class="cursor-pointer rounded-[2px] border border-border-strong bg-bg px-3 py-1.5 font-mono text-xs text-ink-bright transition-colors hover:border-ink-bright hover:bg-surface-hover"
                  onClick={reset}
                  type="button"
                >
                  Retry
                </button>
                <a class="font-mono text-xs text-ink-muted hover:text-ink-bright" href="/">
                  Back to home
                </a>
              </div>
            </section>
          )}
        >
          {props.children}
        </Errored>
      </main>
    </div>
  );
}
