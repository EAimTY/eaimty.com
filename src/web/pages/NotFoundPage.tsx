import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { getSiteTitle } from "../site.ts";

export function NotFoundPage() {
  return (
    <>
      <DocumentTitle title={`Not Found - ${getSiteTitle()}`} />
      <section class="py-6 space-y-4 font-mono" lang="en">
        <h1 class="text-xl font-bold tracking-tight text-ink-bright sm:text-2xl">
          <span class="mr-2 text-ink-muted">[404]</span>Not Found
        </h1>
        <p class="text-sm text-ink-muted">The requested page does not exist.</p>
        <div class="pt-2">
          <a class="terminal-button" href="/">
            <span aria-hidden="true">[</span>Back to home<span aria-hidden="true">]</span>
          </a>
        </div>
      </section>
    </>
  );
}
