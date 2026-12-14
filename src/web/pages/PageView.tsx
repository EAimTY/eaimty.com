import { createMemo, Loading, Show } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { pageQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { MarkdownView } from "../components/MarkdownView.tsx";
import { ArticleSkeleton } from "../components/Skeletons.tsx";
import { NotFoundPage } from "./NotFoundPage.tsx";

export interface PageViewProps {
  readonly slug: string;
}

export function PageView(props: PageViewProps) {
  const page = createMemo(() => pageQuery(props.slug));

  return (
    <Loading fallback={<ArticleSkeleton />} on={props.slug}>
      <Show fallback={<NotFoundPage />} when={page()}>
        {(entry) => (
          <>
            <DocumentTitle title={`${entry().title} - ${SITE_TITLE}`} />
            <article class="space-y-6">
              <header class="border-b border-border pb-4">
                <h1 class="text-2xl font-bold leading-snug tracking-tight text-ink-bright sm:text-[1.75rem]">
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
