import { createMemo, Loading } from "solid-js";
import { SITE_TITLE } from "../../shared/site.ts";
import { postsQuery } from "../api.ts";
import { DocumentTitle } from "../components/DocumentTitle.tsx";
import { PostList } from "../components/PostList.tsx";
import { PostListSkeleton } from "../components/Skeletons.tsx";

function HomePostsContent() {
  const posts = createMemo(() => postsQuery());

  return (
    <section class="space-y-5">
      <h1 class="text-xl font-bold tracking-tight text-ink-bright">List of Posts</h1>
      <PostList posts={posts()} />
    </section>
  );
}

export function HomePage() {
  return (
    <>
      <DocumentTitle title={SITE_TITLE} />
      <Loading fallback={<PostListSkeleton />}>
        <HomePostsContent />
      </Loading>
    </>
  );
}
