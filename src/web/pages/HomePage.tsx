import { createMemo, Loading } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { postsQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { LoadingIndicator } from "../components/LoadingIndicator.tsx";
import { PostList } from "../components/PostList.tsx";

function HomePostsContent() {
  const posts = createMemo(() => postsQuery());

  return (
    <section class="space-y-5">
      <h1 class="font-mono text-lg font-bold tracking-tight text-ink-bright sm:text-xl" lang="en">
        <span aria-hidden="true" class="mr-2 font-normal text-ink-muted">
          #
        </span>
        List of Posts
      </h1>
      <PostList posts={posts()} />
    </section>
  );
}

export function HomePage() {
  return (
    <>
      <DocumentTitle title={SITE_TITLE} />
      <Loading fallback={<LoadingIndicator isInline={false} message="Loading..." />}>
        <HomePostsContent />
      </Loading>
    </>
  );
}
