import { SITE_TITLE } from "../../shared/site.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";

export function NotFoundPage() {
  return (
    <>
      <DocumentTitle title={`Not Found - ${SITE_TITLE}`} />
      <section class="py-10 text-center space-y-4">
        <p class="font-mono text-4xl font-bold tracking-tight text-ink-bright">404</p>
        <h1 class="text-lg font-semibold text-ink">Not Found</h1>
        <p class="text-sm text-ink-muted">The requested page does not exist.</p>
        <div class="pt-2">
          <a
            class="inline-flex items-center rounded-[2px] border border-border-strong bg-surface px-3.5 py-1.5 font-mono text-xs text-ink-bright transition-colors hover:border-ink-bright hover:bg-surface-hover hover:no-underline"
            href="/"
          >
            Back to home
          </a>
        </div>
      </section>
    </>
  );
}
