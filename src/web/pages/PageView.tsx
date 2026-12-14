import { createMemo, Loading, Show } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { pageQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { LoadingIndicator } from "../components/LoadingIndicator.tsx";
import { MarkdownView } from "../components/MarkdownView.tsx";
import { NotFoundPage } from "./NotFoundPage.tsx";

export interface PageViewProps {
  readonly slug: string;
}

export function PageView(props: PageViewProps) {
  const page = createMemo(() => pageQuery(props.slug));

  return (
    <Loading fallback={<LoadingIndicator isInline={false} message="Loading..." />} on={props.slug}>
      <Show fallback={<NotFoundPage />} when={page()}>
        {(entry) => (
          <>
            <DocumentTitle title={`${entry().title} - ${SITE_TITLE}`} />
            <article class="space-y-6">
              <header class="border-b border-border-strong pb-4">
                <h1 class="font-mono text-xl font-bold leading-snug tracking-tight text-ink-bright sm:text-2xl">
                  {entry().title}
                </h1>
              </header>
              <MarkdownView isComment={false} markdown={entry().body} />
            </article>
          </>
        )}
      </Show>
    </Loading>
  );
}
