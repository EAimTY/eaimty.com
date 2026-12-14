import { createMemo, Loading, Show } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { postsByYearQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { LoadingIndicator } from "../components/LoadingIndicator.tsx";
import { PostList } from "../components/PostList.tsx";
import { NotFoundPage } from "./NotFoundPage.tsx";

export interface YearPageProps {
  readonly year: string;
}

export function YearPage(props: YearPageProps) {
  const posts = createMemo(() => postsByYearQuery(props.year));

  return (
    <Loading fallback={<LoadingIndicator isInline={false} message="Loading..." />} on={props.year}>
      <Show fallback={<NotFoundPage />} when={posts()}>
        {(entries) => (
          <>
            <DocumentTitle title={`Posts in ${props.year} - ${SITE_TITLE}`} />
            <section class="space-y-5">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <h1
                  class="font-mono text-lg font-bold tracking-tight text-ink-bright sm:text-xl"
                  lang="en"
                >
                  <span aria-hidden="true" class="mr-2 font-normal text-ink-muted">
                    #
                  </span>
                  Posts in {props.year}
                </h1>
                <a class="terminal-button" href="/" lang="en">
                  <span aria-hidden="true">[← </span>All posts<span aria-hidden="true">]</span>
                </a>
              </div>
              <PostList posts={entries()} />
            </section>
          </>
        )}
      </Show>
    </Loading>
  );
}
