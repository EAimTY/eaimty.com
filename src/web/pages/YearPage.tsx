import { createMemo, Loading, Show } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { postsByYearQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { PostList } from "../components/PostList.tsx";
import { PostListSkeleton } from "../components/Skeletons.tsx";
import { NotFoundPage } from "./NotFoundPage.tsx";

export interface YearPageProps {
  readonly year: string;
}

export function YearPage(props: YearPageProps) {
  const posts = createMemo(() => postsByYearQuery(props.year));

  return (
    <Loading fallback={<PostListSkeleton />} on={props.year}>
      <Show fallback={<NotFoundPage />} when={posts()}>
        {(entries) => (
          <>
            <DocumentTitle title={`Posts in ${props.year} - ${SITE_TITLE}`} />
            <section class="space-y-5">
              <div class="flex flex-wrap items-baseline justify-between gap-3">
                <h1 class="text-xl font-bold tracking-tight text-ink-bright">
                  Posts in {props.year}
                </h1>
                <a class="font-mono text-xs text-ink-muted hover:text-ink-bright" href="/">
                  ← All posts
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
