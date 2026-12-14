import { For } from "solid-js";

const POST_ROW_WIDTHS: readonly string[] = ["w-3/4", "w-2/3", "w-4/5", "w-3/5", "w-5/6", "w-7/12"];

const ARTICLE_LINE_WIDTHS: readonly string[] = ["w-full", "w-11/12", "w-5/6", "w-full", "w-4/5"];

const COMMENT_PLACEHOLDER_KEYS: readonly number[] = [0, 1];

export function PostListSkeleton() {
  return (
    <section aria-label="Loading posts" class="space-y-5" role="status">
      <span class="sr-only">Loading posts...</span>
      <div class="skeleton-line h-7 w-40" />
      <div class="divide-y divide-border border-y border-border">
        <For each={POST_ROW_WIDTHS}>
          {(titleWidth) => (
            <div class="flex flex-col gap-2 py-3.5 sm:flex-row sm:items-center sm:justify-between">
              <span class={["skeleton-line h-4", titleWidth]} />
              <span class="skeleton-line h-3.5 w-24 shrink-0" />
            </div>
          )}
        </For>
      </div>
    </section>
  );
}

export function ArticleSkeleton() {
  return (
    <article aria-label="Loading article" class="space-y-6" role="status">
      <span class="sr-only">Loading article...</span>
      <header class="space-y-3 border-b border-border pb-5">
        <div class="skeleton-line h-8 w-4/5" />
        <div class="skeleton-line h-4 w-28" />
      </header>
      <div class="space-y-3">
        <For each={ARTICLE_LINE_WIDTHS}>
          {(lineWidth) => <span class={["skeleton-line h-4", lineWidth]} />}
        </For>
      </div>
      <div class="rounded-[3px] border border-border bg-code-bg p-4 space-y-2.5">
        <span class="skeleton-line h-3.5 w-2/3" />
        <span class="skeleton-line h-3.5 w-5/6" />
        <span class="skeleton-line h-3.5 w-1/2" />
      </div>
      <div class="space-y-3">
        <span class="skeleton-line h-4 w-full" />
        <span class="skeleton-line h-4 w-3/4" />
      </div>
    </article>
  );
}

export function CommentsSkeleton() {
  return (
    <section aria-label="Loading comments" class="space-y-5" role="status">
      <span class="sr-only">Loading comments...</span>
      <div class="skeleton-line h-6 w-32" />
      <div class="space-y-4">
        <For each={COMMENT_PLACEHOLDER_KEYS}>
          {() => (
            <div class="rounded-[3px] border border-border bg-surface p-4 space-y-3">
              <div class="flex items-center gap-3">
                <span class="skeleton-line h-8 w-8 shrink-0" />
                <div class="flex-1 space-y-1.5">
                  <span class="skeleton-line h-3.5 w-28" />
                  <span class="skeleton-line h-3 w-36" />
                </div>
              </div>
              <div class="space-y-2">
                <span class="skeleton-line h-3.5 w-full" />
                <span class="skeleton-line h-3.5 w-4/5" />
              </div>
            </div>
          )}
        </For>
      </div>
    </section>
  );
}
