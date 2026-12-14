/**
 * Post comment thread and GitHub App OAuth comment composer in retro-terminal /
 * BBS log style.
 *
 * # Data & Reactivity Contracts
 * - Loads `GET /api/comments/:issueNumber` and `GET /api/comments/auth/me` in
 *   parallel via two independent SolidJS v2 async `createMemo`s under a single
 *   `<Errored>` and `<Loading on={props.issueNumber}>` boundary pair.
 * - Renders legacy and live GitHub comments in one unified ascending list using
 *   `<For each={...} keyed={(item) => item.id}>`, with DOMPurify-sanitized
 *   Markdown bodies (`isComment: true`) and referrer-stripped lazy avatars.
 * - Uses SolidJS v2 writable derived signals tied to `props.issueNumber` so
 *   composer draft, tab mode, error banners, optimistic additions, and polite
 *   status announcements reset automatically when navigating between posts
 *   without imperative effects.
 * - Login uses a standard anchor with `rel="external"` so `@solidjs/router` v2
 *   skips SPA click interception and preloading, initiating a real full-page
 *   HTTP navigation to `/api/comments/auth/login`.
 * - Submitting a comment appends the created `CommentItem` immediately (deduped
 *   by `id`) and triggers `refresh(fetchedComments)` in the background; `401`
 *   responses surface an inline error and call `refresh(auth)` to flip cleanly
 *   back to the unauthenticated login flow.
 *
 * # Accessibility Contracts
 * - Composer editor mode implements the WAI-ARIA Tabs pattern (`role="tablist"`,
 *   `role="tab"`, `aria-selected`, `aria-controls`, roving `tabindex`, and
 *   `role="tabpanel"` linked via `aria-labelledby`), supporting `ArrowLeft`,
 *   `ArrowRight`, `Home`, and `End` with immediate tab activation and focus
 *   transfer. Both tabpanels remain mounted in the DOM and toggle visibility
 *   via `hidden` so `aria-controls` IDREFs never dangle and textarea edit
 *   history, selection, and resize height survive mode switches, while preview
 *   Markdown renders only when visible.
 * - Inline action errors are discriminated by `kind` (`"submit" | "logout"`):
 *   both surface in the `role="alert"` banner scoped to the active
 *   `issueNumber`, while `#comment-textarea` sets `aria-invalid="true"` and
 *   links `#comment-submit-error` in `aria-describedby` only for `"submit"`
 *   errors.
 * - A single `sr-only` polite live region (`role="status"`, `aria-live="polite"`,
 *   `aria-atomic="true"`) announces comment-post and logout completions,
 *   clearing and re-emitting via `requestAnimationFrame` (cleaned up on unmount
 *   and scoped to the active `issueNumber`) so consecutive identical messages
 *   are reliably detected by assistive technologies.
 */

import {
  createMemo,
  createSignal,
  Errored,
  For,
  Loading,
  onCleanup,
  refresh,
  Show,
} from "solid-js";
import type { AuthMeResponse, AuthUser, CommentItem } from "../../shared/types.ts";
import {
  buildCommentLoginUrl,
  fetchAuthMe,
  fetchComments,
  logoutComments,
  postComment,
} from "../api.ts";
import { LoadingIndicator } from "./LoadingIndicator.tsx";
import { MarkdownView } from "./MarkdownView.tsx";

export interface CommentsSectionProps {
  readonly issueNumber: number;
  readonly returnPath: string;
}

interface CommentActionError {
  readonly kind: "submit" | "logout";
  readonly message: string;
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

interface CommentCardProps {
  readonly comment: CommentItem;
  readonly index: number;
}

function CommentCard(props: CommentCardProps) {
  return (
    <li class="border border-border-strong bg-surface">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-bg px-3.5 py-2 font-mono text-xs">
        <div class="flex min-w-0 items-center gap-2.5">
          <span class="shrink-0 tabular-nums text-ink-muted">#{props.index + 1}</span>
          <img
            alt=""
            class="h-6 w-6 shrink-0 border border-border-strong bg-bg object-cover"
            decoding="async"
            height="24"
            loading="lazy"
            referrerpolicy="no-referrer"
            src={props.comment.user.avatarUrl}
            width="24"
          />
          <span class="flex min-w-0 items-center">
            <span aria-hidden="true" class="shrink-0 text-ink-muted">
              @
            </span>
            <Show
              fallback={
                <span class="truncate font-bold text-ink-bright">{props.comment.user.login}</span>
              }
              when={props.comment.user.htmlUrl}
            >
              {(htmlUrl) => (
                <a
                  class="truncate py-0.5 font-bold leading-normal text-ink-bright underline decoration-border-strong decoration-dotted underline-offset-4 hover:bg-ink-bright hover:text-bg hover:no-underline"
                  href={htmlUrl()}
                  rel="noopener noreferrer"
                >
                  {props.comment.user.login}
                </a>
              )}
            </Show>
          </span>
        </div>
        <time class="shrink-0 tabular-nums text-ink-muted" datetime={props.comment.createdAt}>
          {formatCommentTimestamp(props.comment.createdAt)}
        </time>
      </div>
      <div class="px-3.5 py-3">
        <MarkdownView isComment={true} markdown={props.comment.body} />
      </div>
    </li>
  );
}

function CommentsThread(props: { readonly comments: readonly CommentItem[] | null }) {
  const commentCount = createMemo(() => (props.comments !== null ? props.comments.length : 0));

  return (
    <div class="space-y-4">
      <h2 class="font-mono text-base font-bold tracking-tight text-ink-bright sm:text-lg" lang="en">
        <span aria-hidden="true" class="mr-2 font-normal text-ink-muted">
          #
        </span>
        Comments
        <Show when={commentCount() > 0}>
          <span class="ml-2 text-sm font-normal text-ink-muted">({commentCount()})</span>
        </Show>
      </h2>

      <Show
        fallback={
          <p class="font-mono text-sm text-ink-muted" lang="en">
            Comments are currently unavailable for this post.
          </p>
        }
        when={props.comments}
      >
        {(items) => (
          <Show
            fallback={
              <p class="font-mono text-sm text-ink-muted" lang="en">
                No comments yet.
              </p>
            }
            when={items().length > 0}
          >
            <ol class="space-y-4">
              <For each={items()} keyed={(item) => item.id}>
                {(comment, index) => <CommentCard comment={comment()} index={index()} />}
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
  readonly hasSubmitError: boolean;
  readonly onDraftInput: (value: string) => void;
  readonly onSetPreview: (shouldPreview: boolean) => void;
  readonly onSubmit: () => Promise<void>;
  readonly onLogout: () => Promise<void>;
}

function AuthenticatedComposer(props: AuthenticatedComposerProps) {
  let writeTabButton: HTMLButtonElement | undefined;
  let previewTabButton: HTMLButtonElement | undefined;

  const canSubmit = createMemo(() => !props.isSubmitting && props.draft.trim().length > 0);
  const describedBy = createMemo(() =>
    props.hasSubmitError
      ? "comment-guidelines comment-shortcut-hint comment-submit-error"
      : "comment-guidelines comment-shortcut-hint",
  );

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

  const handleTabKeyDown = (event: KeyboardEvent) => {
    if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
      event.preventDefault();
      const shouldShowPreview = !props.isPreview;
      props.onSetPreview(shouldShowPreview);
      if (shouldShowPreview) {
        previewTabButton?.focus();
      } else {
        writeTabButton?.focus();
      }
      return;
    }

    if (event.key === "Home") {
      event.preventDefault();
      props.onSetPreview(false);
      writeTabButton?.focus();
      return;
    }

    if (event.key === "End") {
      event.preventDefault();
      props.onSetPreview(true);
      previewTabButton?.focus();
    }
  };

  return (
    <form class="space-y-3" onSubmit={handleFormSubmit}>
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex min-w-0 items-center gap-2.5">
          <img
            alt=""
            class="h-6 w-6 shrink-0 border border-border-strong bg-bg object-cover"
            decoding="async"
            height="24"
            loading="lazy"
            referrerpolicy="no-referrer"
            src={props.user.avatarUrl}
            width="24"
          />
          <span class="flex min-w-0 items-center font-mono text-sm">
            <span aria-hidden="true" class="shrink-0 text-ink-muted">
              @
            </span>
            <a
              class="truncate py-0.5 font-bold leading-normal text-ink-bright underline decoration-border-strong decoration-dotted underline-offset-4 hover:bg-ink-bright hover:text-bg hover:no-underline"
              href={props.user.htmlUrl}
              rel="noopener noreferrer"
            >
              {props.user.login}
            </a>
          </span>
        </div>
        <button
          class="terminal-button"
          disabled={props.isLoggingOut}
          lang="en"
          onClick={() => void props.onLogout()}
          type="button"
        >
          <span aria-hidden="true">[</span>
          {props.isLoggingOut ? "Logging out..." : "Logout"}
          <span aria-hidden="true">]</span>
        </button>
      </div>

      <p class="font-mono text-xs leading-relaxed text-ink-muted" id="comment-guidelines" lang="en">
        {FRIENDLY_COMMENT_NOTICE}
      </p>

      <div class="border border-border-strong bg-bg">
        <div
          aria-label="Comment editor mode"
          class="flex items-stretch border-b border-border-strong bg-surface font-mono text-xs"
          lang="en"
          role="tablist"
        >
          <button
            aria-controls="comment-panel-write"
            aria-selected={!props.isPreview ? "true" : "false"}
            class={[
              "min-h-9 cursor-pointer border-r border-border-strong px-3.5",
              {
                "bg-ink-bright font-bold text-bg": !props.isPreview,
                "text-ink-muted hover:bg-surface-hover hover:text-ink-bright": props.isPreview,
              },
            ]}
            id="comment-tab-write"
            onClick={() => props.onSetPreview(false)}
            onKeyDown={handleTabKeyDown}
            ref={(element) => {
              writeTabButton = element;
            }}
            role="tab"
            tabindex={!props.isPreview ? 0 : -1}
            type="button"
          >
            <span aria-hidden="true">[</span>Write<span aria-hidden="true">]</span>
          </button>
          <button
            aria-controls="comment-panel-preview"
            aria-selected={props.isPreview ? "true" : "false"}
            class={[
              "min-h-9 cursor-pointer border-r border-border-strong px-3.5",
              {
                "bg-ink-bright font-bold text-bg": props.isPreview,
                "text-ink-muted hover:bg-surface-hover hover:text-ink-bright": !props.isPreview,
              },
            ]}
            id="comment-tab-preview"
            onClick={() => props.onSetPreview(true)}
            onKeyDown={handleTabKeyDown}
            ref={(element) => {
              previewTabButton = element;
            }}
            role="tab"
            tabindex={props.isPreview ? 0 : -1}
            type="button"
          >
            <span aria-hidden="true">[</span>Preview<span aria-hidden="true">]</span>
          </button>
        </div>

        <div
          aria-labelledby="comment-tab-write"
          hidden={props.isPreview}
          id="comment-panel-write"
          role="tabpanel"
        >
          <label class="sr-only" for="comment-textarea" lang="en">
            Comment body (Markdown supported)
          </label>
          <textarea
            aria-describedby={describedBy()}
            aria-invalid={props.hasSubmitError ? "true" : "false"}
            class="block min-h-36 w-full resize-y bg-bg px-3.5 py-3 font-mono text-sm leading-relaxed text-ink placeholder:text-ink-muted focus-visible:outline-2 focus-visible:outline-ink-bright focus-visible:-outline-offset-2 disabled:cursor-not-allowed disabled:text-ink-muted"
            disabled={props.isSubmitting}
            id="comment-textarea"
            onInput={(event) => props.onDraftInput(event.currentTarget.value)}
            onKeyDown={handleTextareaKeyDown}
            placeholder="Write a comment in Markdown..."
            rows={5}
            value={props.draft}
          />
        </div>

        <div
          aria-labelledby="comment-tab-preview"
          class="min-h-36 px-3.5 py-3"
          hidden={!props.isPreview}
          id="comment-panel-preview"
          role="tabpanel"
          // biome-ignore lint/a11y/noNoninteractiveTabindex: WAI-ARIA APG Tabs pattern sets tabindex="0" on tabpanels whose preview content may have no focusable elements.
          tabindex="0"
        >
          <Show when={props.isPreview}>
            <Show
              fallback={
                <p class="font-mono text-sm text-ink-muted" lang="en">
                  Nothing to preview.
                </p>
              }
              when={props.draft.trim().length > 0}
            >
              <MarkdownView isComment={true} markdown={props.draft} />
            </Show>
          </Show>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3">
        <p class="font-mono text-xs text-ink-muted" id="comment-shortcut-hint" lang="en">
          Markdown supported · Ctrl/Cmd + Enter to post
        </p>
        <button
          class="terminal-button terminal-button-primary ml-auto"
          disabled={!canSubmit()}
          lang="en"
          type="submit"
        >
          <span aria-hidden="true">[</span>
          {props.isSubmitting ? "Posting..." : "Comment"}
          <span aria-hidden="true">]</span>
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
  readonly actionError: CommentActionError | null;
  readonly onDraftInput: (value: string) => void;
  readonly onSetPreview: (shouldPreview: boolean) => void;
  readonly onSubmit: () => Promise<void>;
  readonly onLogout: () => Promise<void>;
}

function CommentActionArea(props: CommentActionAreaProps) {
  const authenticatedUser = createMemo(() => (props.auth.authenticated ? props.auth.user : null));

  return (
    <div class="border border-border-strong bg-surface p-4 space-y-4">
      <h3 class="font-mono text-base font-bold tracking-tight text-ink-bright" lang="en">
        Leave a comment
      </h3>

      <Show when={props.actionError}>
        {(error) => (
          <div
            class="terminal-alert font-mono text-sm"
            id="comment-submit-error"
            lang="en"
            role="alert"
          >
            <span class="mr-2 font-bold">[ERROR]</span>
            {error().message}
          </div>
        )}
      </Show>

      <Show
        fallback={
          <div class="space-y-3" lang="en">
            <p class="font-mono text-xs leading-relaxed text-ink-muted">{COOKIE_CONSENT_NOTICE}</p>
            <div>
              <a
                class="terminal-button terminal-button-primary"
                href={buildCommentLoginUrl(props.returnPath)}
                rel="external"
              >
                <span aria-hidden="true">[</span>Login with GitHub
                <span aria-hidden="true">]</span>
              </a>
            </div>
          </div>
        }
        when={authenticatedUser()}
      >
        {(user) => (
          <AuthenticatedComposer
            draft={props.draft}
            hasSubmitError={props.actionError?.kind === "submit"}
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
  const [actionError, setActionError] = createSignal<CommentActionError | null>(() => {
    void props.issueNumber;
    return null;
  });
  const [appendedComments, setAppendedComments] = createSignal<readonly CommentItem[]>(() => {
    void props.issueNumber;
    return [];
  });
  const [statusMessage, setStatusMessage] = createSignal(() => {
    void props.issueNumber;
    return "";
  });
  const [isSubmitting, setIsSubmitting] = createSignal(false);
  const [isLoggingOut, setIsLoggingOut] = createSignal(false);

  let pendingStatusFrameId: number | null = null;

  const cancelPendingStatusFrame = (): void => {
    if (pendingStatusFrameId !== null) {
      cancelAnimationFrame(pendingStatusFrameId);
      pendingStatusFrameId = null;
    }
  };

  onCleanup(cancelPendingStatusFrame);

  const announceStatus = (message: string, targetIssueNumber: number): void => {
    cancelPendingStatusFrame();
    if (statusMessage() === message) {
      setStatusMessage("");
      pendingStatusFrameId = requestAnimationFrame(() => {
        pendingStatusFrameId = null;
        if (props.issueNumber === targetIssueNumber) {
          setStatusMessage(message);
        }
      });
      return;
    }
    setStatusMessage(message);
  };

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
    setActionError(null);
    try {
      const result = await postComment(targetIssueNumber, trimmedBody);
      if (props.issueNumber !== targetIssueNumber) {
        return;
      }

      if (result.status === "created") {
        setDraft("");
        setIsPreview(false);
        setActionError(null);
        setAppendedComments((previous) => [...previous, result.comment]);
        announceStatus("Comment posted.", targetIssueNumber);
        void refresh(fetchedComments);
        return;
      }

      if (result.status === "unauthorized") {
        setActionError({ kind: "submit", message: result.error });
        void refresh(auth);
        return;
      }

      setActionError({ kind: "submit", message: `Failed to post comment: ${result.error}` });
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleLogout = async (): Promise<void> => {
    if (isLoggingOut()) {
      return;
    }

    const targetIssueNumber = props.issueNumber;
    setIsLoggingOut(true);
    setActionError(null);
    try {
      await logoutComments();
      await refresh(auth);
      if (props.issueNumber === targetIssueNumber) {
        announceStatus("Signed out.", targetIssueNumber);
      }
    } catch (error: unknown) {
      if (props.issueNumber === targetIssueNumber) {
        const message =
          error instanceof Error && error.message.length > 0 ? error.message : "Unexpected error";
        setActionError({ kind: "logout", message: `Failed to log out: ${message}` });
      }
    } finally {
      setIsLoggingOut(false);
    }
  };

  return (
    <section aria-label="Comments" class="space-y-6">
      <p aria-atomic="true" aria-live="polite" class="sr-only" lang="en" role="status">
        {statusMessage()}
      </p>
      <Errored
        fallback={(err, reset) => (
          <div class="terminal-alert p-4 space-y-3 font-mono" lang="en" role="alert">
            <p class="text-sm text-danger">
              <span class="mr-2 font-bold">[ERROR]</span>
              {formatErrorMessage(err())}
            </p>
            <button class="terminal-button" onClick={reset} type="button">
              <span aria-hidden="true">[</span>Retry loading comments
              <span aria-hidden="true">]</span>
            </button>
          </div>
        )}
      >
        <Loading
          fallback={<LoadingIndicator isInline={false} message="Loading comments..." />}
          on={props.issueNumber}
        >
          <div class="space-y-6">
            <CommentsThread comments={visibleComments()} />
            <CommentActionArea
              actionError={actionError()}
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
            />
          </div>
        </Loading>
      </Errored>
    </section>
  );
}
