import { useLocation, useParams } from "@solidjs/router";
import { createMemo, Loading, Show } from "solid-js";
import { isValidSlug, isValidYear, postPath, SITE_TITLE, yearPath } from "../../shared/site.ts";
import { postQuery } from "../api.ts";
import { CommentsSection } from "../components/CommentsSection.tsx";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { MarkdownView } from "../components/MarkdownView.tsx";
import { ArticleSkeleton } from "../components/Skeletons.tsx";
import { NotFoundPage } from "./NotFoundPage.tsx";

interface ValidatedPostParams {
  readonly year: string;
  readonly slug: string;
}

function PostDetailView(props: ValidatedPostParams) {
  const post = createMemo(() => postQuery(props.year, props.slug));

  return (
    <Loading fallback={<ArticleSkeleton />} on={[props.year, props.slug]}>
      <Show fallback={<NotFoundPage />} when={post()}>
        {(entry) => (
          <>
            <DocumentTitle title={`${entry().title} - ${SITE_TITLE}`} />
            <article class="space-y-6">
              <header class="border-b border-border pb-4 space-y-2">
                <h1 class="text-2xl font-bold leading-snug tracking-tight text-ink-bright sm:text-[1.75rem]">
                  {entry().title}
                </h1>
                <p class="font-mono text-sm italic tabular-nums text-ink-muted">
                  <time datetime={entry().date}>
                    <a class="text-ink-muted hover:text-ink-bright" href={yearPath(entry().year)}>
                      {entry().year}
                    </a>
                    <span>{entry().date.slice(4)}</span>
                  </time>
                </p>
              </header>

              <MarkdownView isComment={false} markdown={entry().body} />
            </article>

            <hr class="my-10 border-0 border-t border-border" />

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
