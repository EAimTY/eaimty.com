import { For } from "solid-js";
import { postPath, yearPath } from "../../shared/site.ts";
import type { PostSummary } from "../../shared/types.ts";

export interface PostListProps {
  readonly posts: readonly PostSummary[];
}

function PostListItem(props: { readonly post: PostSummary }) {
  return (
    <li class="flex flex-col gap-1 py-3 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4">
      <a class="text-ink hover:text-ink-bright" href={postPath(props.post.year, props.post.slug)}>
        {props.post.title}
      </a>
      <time
        class="shrink-0 font-mono text-sm tabular-nums text-ink-muted"
        datetime={props.post.date}
      >
        <a class="text-ink-muted hover:text-ink-bright" href={yearPath(props.post.year)}>
          {props.post.year}
        </a>
        <span>{props.post.date.slice(4)}</span>
      </time>
    </li>
  );
}

export function PostList(props: PostListProps) {
  return (
    <ol class="divide-y divide-border border-y border-border">
      <For
        each={props.posts}
        fallback={<li class="py-6 text-sm text-ink-muted">No posts yet.</li>}
        keyed={(post) => post.issueNumber}
      >
        {(post) => <PostListItem post={post()} />}
      </For>
    </ol>
  );
}
