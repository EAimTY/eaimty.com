import { For } from "solid-js";
import { postPath, yearPath } from "../../shared/site.ts";
import type { PostSummary } from "../../shared/types.ts";

export interface PostListProps {
  readonly posts: readonly PostSummary[];
}

function PostListItem(props: { readonly post: PostSummary }) {
  return (
    <li class="flex flex-col gap-1.5 py-3 sm:flex-row sm:items-baseline sm:gap-5">
      <time
        class="inline-flex shrink-0 items-baseline font-mono text-sm tabular-nums text-ink-muted"
        datetime={props.post.date}
      >
        <a
          aria-label={`Posts in ${props.post.year}`}
          class="inline-flex min-h-7 items-center underline decoration-border-strong decoration-dotted underline-offset-4 hover:bg-ink-bright hover:text-bg hover:no-underline"
          href={yearPath(props.post.year)}
          lang="en"
        >
          {props.post.year}
        </a>
        <span aria-hidden="true">{props.post.date.slice(4)}</span>
        <span class="sr-only" lang="en">{`, published ${props.post.date}`}</span>
      </time>
      <a
        class="min-w-0 self-start sm:self-auto text-ink underline decoration-border-strong decoration-dotted underline-offset-4 hover:bg-ink-bright hover:text-bg hover:no-underline"
        href={postPath(props.post.year, props.post.slug)}
      >
        {props.post.title}
      </a>
    </li>
  );
}

export function PostList(props: PostListProps) {
  return (
    <ol class="divide-y divide-border border-y border-border-strong font-mono">
      <For
        each={props.posts}
        fallback={
          <li class="py-6 text-sm text-ink-muted" lang="en">
            No posts yet.
          </li>
        }
        keyed={(post) => post.issueNumber}
      >
        {(post) => <PostListItem post={post()} />}
      </For>
    </ol>
  );
}
