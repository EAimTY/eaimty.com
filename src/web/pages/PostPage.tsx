import { useLocation, useParams } from "@solidjs/router";
import { createMemo, Loading, Show } from "solid-js";
import { isValidSlug, isValidYear, postPath, yearPath } from "../../shared/site.ts";
import { postQuery } from "../api.ts";
import { CommentsSection } from "../components/CommentsSection.tsx";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { LoadingIndicator } from "../components/LoadingIndicator.tsx";
import { MarkdownView } from "../components/MarkdownView.tsx";
import { getSiteTitle } from "../site.ts";
import { NotFoundPage } from "./NotFoundPage.tsx";

interface ValidatedPostParams {
  readonly year: string;
  readonly slug: string;
}

function PostDetailView(props: ValidatedPostParams) {
  const post = createMemo(() => postQuery(props.year, props.slug));

  return (
    <Loading
      fallback={<LoadingIndicator isInline={false} message="Loading..." />}
      on={[props.year, props.slug]}
    >
      <Show fallback={<NotFoundPage />} when={post()}>
        {(entry) => (
          <>
            <DocumentTitle title={`${entry().title} - ${getSiteTitle()}`} />
            <article class="space-y-6">
              <header class="border-b border-border-strong pb-4 space-y-2.5">
                <h1 class="font-mono text-xl font-bold leading-snug tracking-tight text-ink-bright sm:text-2xl">
                  {entry().title}
                </h1>
                <p class="font-mono text-sm tabular-nums text-ink-muted">
                  <time class="inline-flex items-baseline" datetime={entry().date}>
                    <a
                      aria-label={`Posts in ${entry().year}`}
                      class="inline-flex min-h-7 items-center underline decoration-border-strong decoration-dotted underline-offset-4 hover:bg-ink-bright hover:text-bg hover:no-underline"
                      href={yearPath(entry().year)}
                      lang="en"
                    >
                      {entry().year}
                    </a>
                    <span aria-hidden="true">{entry().date.slice(4)}</span>
                    <span class="sr-only" lang="en">{`, published ${entry().date}`}</span>
                  </time>
                </p>
              </header>

              <MarkdownView isComment={false} markdown={entry().body} />
            </article>

            <hr class="my-10 border-0 border-t border-dashed border-border-strong" />

            <CommentsSection
              issueNumber={entry().issueNumber}
              returnPath={postPath(entry().year, entry().slug)}
            />
          </>
        )}
      </Show>
    </Loading>
  );
}

type PostRouteParams = {
  readonly year: string | undefined;
  readonly slug: string | undefined;
};

export function PostPage() {
  const params = useParams<PostRouteParams>();
  const location = useLocation();

  const validatedParams = createMemo<ValidatedPostParams | null>(() => {
    if (location.pathname.endsWith("/")) {
      return null;
    }
    const { year, slug } = params;
    if (year === undefined || slug === undefined || !isValidYear(year) || !isValidSlug(slug)) {
      return null;
    }
    return { year, slug };
  });

  return (
    <Show fallback={<NotFoundPage />} when={validatedParams()}>
      {(route) => <PostDetailView slug={route().slug} year={route().year} />}
    </Show>
  );
}
