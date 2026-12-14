/**
 * Post comment thread and GitHub App OAuth comment composer.
 *
 * # Data & Reactivity Contracts
 * - Loads `GET /api/comments/:issueNumber` and `GET /api/comments/auth/me` in
 *   parallel via two independent SolidJS v2 async `createMemo`s under a single
 *   `<Errored>` and `<Loading on={props.issueNumber}>` boundary pair.
 * - Renders legacy and live GitHub comments in one unified ascending list using
 *   `<For each={...} keyed={(item) => item.id}>`, with DOMPurify-sanitized
 *   Markdown bodies (`isComment: true`) and referrer-stripped lazy avatars.
 * - Uses SolidJS v2 writable derived signals tied to `props.issueNumber` so
 *   composer draft, tab mode, error banners, and optimistic additions reset
 *   automatically when navigating between posts without imperative effects.
 * - Login uses a standard anchor with `rel="external"` so `@solidjs/router` v2
 *   skips SPA click interception and preloading, initiating a real full-page
 *   HTTP navigation to `/api/comments/auth/login`.
 * - Submitting a comment appends the created `CommentItem` immediately (deduped
 *   by `id`) and triggers `refresh(fetchedComments)` in the background; `401`
 *   responses surface an inline error and call `refresh(auth)` to flip cleanly
 *   back to the unauthenticated login flow.
 */

import { createMemo, createSignal, Errored, For, Loading, refresh, Show } from "solid-js";
import type { AuthMeResponse, AuthUser, CommentItem } from "../../shared/types.ts";
import {
  buildCommentLoginUrl,
  fetchAuthMe,
  fetchComments,
  logoutComments,
  postComment,
} from "../api.ts";
import { MarkdownView } from "./MarkdownView.tsx";
import { CommentsSkeleton } from "./Skeletons.tsx";

export interface CommentsSectionProps {
  readonly issueNumber: number;
  readonly returnPath: string;
}

const COOKIE_CONSENT_NOTICE =
  "Clicking the login button means you agree to use an HttpOnly cookie to maintain your GitHub comment session.";

const FRIENDLY_COMMENT_NOTICE =
  "Before commenting, please think about whether your comment is meaningful? Is it related to the topic? Is it rational and friendly? If you were someone else, would you feel uncomfortable seeing this comment?";

function formatCommentTimestamp(isoTimestamp: string): string {
  const parsed = new Date(isoTimestamp);
  return Number.isNaN(parsed.getTime()) ? isoTimestamp : parsed.toLocaleString();
}

function formatErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message.length > 0) {
    return error.message;
  }
  return "Failed to load comments.";
}

function CommentCard(props: { readonly comment: CommentItem }) {
  return (
    <li class="rounded-[3px] border border-border bg-surface p-4">
      <div class="mb-3 flex items-center gap-3 border-b border-border pb-2.5">
        <img
          alt={`${props.comment.user.login}'s avatar`}
          class="h-8 w-8 shrink-0 rounded-[2px] border border-border-strong bg-bg object-cover"
          decoding="async"
          height="32"
          loading="lazy"
          referrerpolicy="no-referrer"
          src={props.comment.user.avatarUrl}
          width="32"
        />
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
            <Show
              fallback={
                <span class="truncate font-semibold text-ink-bright">
                  {props.comment.user.login}
                </span>
              }
              when={props.comment.user.htmlUrl}
            >
              {(htmlUrl) => (
                <a
                  class="truncate font-semibold text-ink-bright hover:underline"
                  href={htmlUrl()}
                  rel="noopener noreferrer"
                >
                  {props.comment.user.login}
                </a>
              )}
            </Show>
            <time
              class="shrink-0 font-mono text-xs tabular-nums text-ink-muted"
              datetime={props.comment.createdAt}
            >
              {formatCommentTimestamp(props.comment.createdAt)}
            </time>
          </div>
        </div>
      </div>
      <MarkdownView isComment={true} markdown={props.comment.body} />
    </li>
  );
}

function CommentsThread(props: { readonly comments: readonly CommentItem[] | null }) {
  const commentCount = createMemo(() => (props.comments !== null ? props.comments.length : 0));

  return (
    <div class="space-y-4">
      <div class="flex items-baseline justify-between gap-3">
        <h2 class="text-lg font-bold tracking-tight text-ink-bright">
          Comments
          <Show when={commentCount() > 0}>
            <span class="ml-2 font-mono text-sm font-normal text-ink-muted">
              ({commentCount()})
            </span>
          </Show>
        </h2>
      </div>

      <Show
        fallback={
          <p class="text-sm text-ink-muted">Comments are currently unavailable for this post.</p>
        }
        when={props.comments}
      >
        {(items) => (
          <Show
            fallback={<p class="text-sm italic text-ink-muted">No comment yet</p>}
            when={items().length > 0}
          >
            <ol class="space-y-4">
              <For each={items()} keyed={(item) => item.id}>
                {(comment) => <CommentCard comment={comment()} />}
              </For>
            </ol>
          </Show>
        )}
      </Show>
    </div>
  );
}

interface AuthenticatedComposerProps {
  readonly user: AuthUser;
  readonly draft: string;
  readonly isPreview: boolean;
  readonly isSubmitting: boolean;
  readonly isLoggingOut: boolean;
  readonly onDraftInput: (value: string) => void;
  readonly onSetPreview: (shouldPreview: boolean) => void;
  readonly onSubmit: () => Promise<void>;
  readonly onLogout: () => Promise<void>;
}

function AuthenticatedComposer(props: AuthenticatedComposerProps) {
  const canSubmit = createMemo(() => !props.isSubmitting && props.draft.trim().length > 0);

  const handleFormSubmit = (event: SubmitEvent) => {
    event.preventDefault();
    if (canSubmit()) {
      void props.onSubmit();
    }
  };

  const handleTextareaKeyDown = (event: KeyboardEvent) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter" && canSubmit()) {
      event.preventDefault();
      void props.onSubmit();
    }
  };

  return (
    <form class="space-y-3" onSubmit={handleFormSubmit}>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex min-w-0 items-center gap-2.5">
          <img
            alt={`${props.user.login}'s avatar`}
            class="h-7 w-7 shrink-0 rounded-[2px] border border-border-strong bg-bg object-cover"
            decoding="async"
            height="28"
            loading="lazy"
            referrerpolicy="no-referrer"
            src={props.user.avatarUrl}
            width="28"
          />
          <a
            class="truncate text-sm font-semibold text-ink-bright hover:underline"
            href={props.user.htmlUrl}
            rel="noopener noreferrer"
          >
            {props.user.login}
          </a>
        </div>
        <button
          class="cursor-pointer rounded-[2px] border border-border-strong bg-bg px-2.5 py-1 font-mono text-xs text-ink-muted transition-colors hover:border-ink-bright hover:text-ink-bright disabled:cursor-not-allowed disabled:opacity-50"
          disabled={props.isLoggingOut}
          onClick={() => void props.onLogout()}
          type="button"
        >
          {props.isLoggingOut ? "Logging out..." : "Logout"}
        </button>
      </div>

      <p class="text-xs leading-relaxed text-ink-muted">{FRIENDLY_COMMENT_NOTICE}</p>

      <div class="overflow-hidden rounded-[3px] border border-border-strong bg-bg">
        <div
          aria-label="Comment editor mode"
          class="flex items-center border-b border-border bg-surface"
          role="tablist"
        >
          <button
            aria-selected={!props.isPreview ? "true" : "false"}
            class={[
              "cursor-pointer border-r border-border px-3.5 py-2 font-mono text-xs transition-colors",
              {
                "bg-bg text-ink-bright font-semibold": !props.isPreview,
                "text-ink-muted hover:text-ink": props.isPreview,
              },
            ]}
            onClick={() => props.onSetPreview(false)}
            role="tab"
            type="button"
          >
            Write
          </button>
          <button
            aria-selected={props.isPreview ? "true" : "false"}
            class={[
              "cursor-pointer border-r border-border px-3.5 py-2 font-mono text-xs transition-colors",
              {
                "bg-bg text-ink-bright font-semibold": props.isPreview,
                "text-ink-muted hover:text-ink": !props.isPreview,
              },
            ]}
            onClick={() => props.onSetPreview(true)}
            role="tab"
            type="button"
          >
            Preview
          </button>
        </div>

        <Show
          fallback={
            <div class="min-h-32 px-3.5 py-3">
              <Show
                fallback={<p class="text-sm italic text-ink-muted">Nothing to preview</p>}
                when={props.draft.trim().length > 0}
              >
                <MarkdownView isComment={true} markdown={props.draft} />
              </Show>
            </div>
          }
          when={!props.isPreview}
        >
          <textarea
            aria-label="Leave a comment"
            class="block min-h-32 w-full resize-y bg-bg px-3.5 py-3 font-sans text-base text-ink placeholder:text-ink-muted/70 focus:outline-none disabled:opacity-60"
            disabled={props.isSubmitting}
            onInput={(event) => props.onDraftInput(event.currentTarget.value)}
            onKeyDown={handleTextareaKeyDown}
            placeholder="Leave a comment"
            rows={5}
            value={props.draft}
          />
        </Show>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3">
        <span class="hidden font-mono text-xs text-ink-muted sm:inline">
          Markdown supported · Ctrl/Cmd + Enter to post
        </span>
        <button
          class="ml-auto cursor-pointer rounded-[2px] border border-ink bg-surface px-4 py-1.5 font-mono text-xs font-semibold text-ink-bright transition-colors hover:border-ink-bright hover:bg-surface-hover disabled:cursor-not-allowed disabled:border-border disabled:text-ink-muted disabled:opacity-60"
          disabled={!canSubmit()}
          type="submit"
        >
          {props.isSubmitting ? "Posting..." : "Comment"}
        </button>
      </div>
    </form>
  );
}

interface CommentActionAreaProps {
  readonly auth: AuthMeResponse;
  readonly returnPath: string;
  readonly draft: string;
  readonly isPreview: boolean;
  readonly isSubmitting: boolean;
  readonly isLoggingOut: boolean;
  readonly submitError: string | null;
  readonly onDraftInput: (value: string) => void;
  readonly onSetPreview: (shouldPreview: boolean) => void;
  readonly onSubmit: () => Promise<void>;
  readonly onLogout: () => Promise<void>;
}

function CommentActionArea(props: CommentActionAreaProps) {
  const authenticatedUser = createMemo(() => (props.auth.authenticated ? props.auth.user : null));

  return (
    <div class="rounded-[3px] border border-border bg-surface p-4 space-y-4">
      <h3 class="text-base font-bold tracking-tight text-ink-bright">Leave a comment</h3>

      <Show when={props.submitError}>
        {(errorText) => (
          <div
            class="rounded-[2px] border border-danger/60 bg-danger/10 px-3 py-2 text-sm text-danger"
            role="alert"
          >
            {errorText()}
          </div>
        )}
      </Show>

      <Show
        fallback={
          <div class="space-y-3">
            <p class="text-xs leading-relaxed text-ink-muted">{COOKIE_CONSENT_NOTICE}</p>
            <div>
              <a
                class="inline-flex items-center rounded-[2px] border border-border-strong bg-bg px-3.5 py-2 font-mono text-xs font-semibold text-ink-bright transition-colors hover:border-ink-bright hover:bg-surface-hover hover:no-underline"
                href={buildCommentLoginUrl(props.returnPath)}
                rel="external"
              >
                Login with GitHub
              </a>
            </div>
          </div>
        }
        when={authenticatedUser()}
      >
        {(user) => (
          <AuthenticatedComposer
            draft={props.draft}
            isLoggingOut={props.isLoggingOut}
            isPreview={props.isPreview}
            isSubmitting={props.isSubmitting}
            onDraftInput={props.onDraftInput}
            onLogout={props.onLogout}
            onSetPreview={props.onSetPreview}
            onSubmit={props.onSubmit}
            user={user()}
          />
        )}
      </Show>
    </div>
  );
}

export function CommentsSection(props: CommentsSectionProps) {
  const fetchedComments = createMemo(() => fetchComments(props.issueNumber));
  const auth = createMemo(() => fetchAuthMe());

  const [draft, setDraft] = createSignal(() => {
    void props.issueNumber;
    return "";
  });
  const [isPreview, setIsPreview] = createSignal(() => {
    void props.issueNumber;
    return false;
  });
  const [submitError, setSubmitError] = createSignal<string | null>(() => {
    void props.issueNumber;
    return null;
  });
  const [appendedComments, setAppendedComments] = createSignal<readonly CommentItem[]>(() => {
    void props.issueNumber;
    return [];
  });
  const [isSubmitting, setIsSubmitting] = createSignal(false);
  const [isLoggingOut, setIsLoggingOut] = createSignal(false);

  const visibleComments = createMemo<readonly CommentItem[] | null>(() => {
    const serverComments = fetchedComments();
    if (serverComments === null) {
      return null;
    }
    const extraComments = appendedComments();
    if (extraComments.length === 0) {
      return serverComments;
    }
    const existingIds = new Set(serverComments.map((item) => item.id));
    const pendingAdditions = extraComments.filter((item) => !existingIds.has(item.id));
    return pendingAdditions.length === 0
      ? serverComments
      : [...serverComments, ...pendingAdditions];
  });

  const handleSubmit = async (): Promise<void> => {
    const targetIssueNumber = props.issueNumber;
    const trimmedBody = draft().trim();
    if (trimmedBody.length === 0 || isSubmitting()) {
      return;
    }

    setIsSubmitting(true);
    setSubmitError(null);
    try {
      const result = await postComment(targetIssueNumber, trimmedBody);
      if (props.issueNumber !== targetIssueNumber) {
        return;
      }

      if (result.status === "created") {
        setDraft("");
        setIsPreview(false);
        setSubmitError(null);
        setAppendedComments((previous) => [...previous, result.comment]);
        void refresh(fetchedComments);
        return;
      }

      if (result.status === "unauthorized") {
        setSubmitError(result.error);
        void refresh(auth);
        return;
      }

      setSubmitError(`Failed to post comment: ${result.error}`);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleLogout = async (): Promise<void> => {
    if (isLoggingOut()) {
      return;
    }

    setIsLoggingOut(true);
    setSubmitError(null);
    try {
      await logoutComments();
      await refresh(auth);
    } catch (error: unknown) {
      const message =
        error instanceof Error && error.message.length > 0 ? error.message : "Unexpected error";
      setSubmitError(`Failed to log out: ${message}`);
    } finally {
      setIsLoggingOut(false);
    }
  };

  return (
    <section aria-label="Comments" class="space-y-6">
      <Errored
        fallback={(err, reset) => (
          <div class="rounded-[3px] border border-danger/60 bg-surface p-4 space-y-3" role="alert">
            <p class="text-sm text-danger">{formatErrorMessage(err())}</p>
            <button
              class="cursor-pointer rounded-[2px] border border-border-strong bg-bg px-3 py-1 font-mono text-xs text-ink-bright transition-colors hover:border-ink-bright hover:bg-surface-hover"
              onClick={reset}
              type="button"
            >
              Retry loading comments
            </button>
          </div>
        )}
      >
        <Loading fallback={<CommentsSkeleton />} on={props.issueNumber}>
          <div class="space-y-6">
            <CommentsThread comments={visibleComments()} />
            <CommentActionArea
              auth={auth()}
              draft={draft()}
              isLoggingOut={isLoggingOut()}
              isPreview={isPreview()}
              isSubmitting={isSubmitting()}
              onDraftInput={setDraft}
              onLogout={handleLogout}
              onSetPreview={setIsPreview}
              onSubmit={handleSubmit}
              returnPath={props.returnPath}
              submitError={submitError()}
            />
          </div>
        </Loading>
      </Errored>
    </section>
  );
}
