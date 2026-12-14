/**
 * Client-side Markdown renderer component with post-sanitization DOM
 * enhancements and polite screen-reader status announcements.
 *
 * # Rendering & Security Contract
 * - Computes DOMPurify-sanitized HTML via `renderMarkdownToSafeHtml` before
 *   assigning `innerHTML` on `.markdown-body`.
 * - Runs `enhanceMarkdownContainer` inside a SolidJS v2 `createEffect` after
 *   `innerHTML` updates so code-block wrappers, copy buttons, keyboard-focusable
 *   scroll regions, and table scroll wrappers are attached only to sanitized DOM
 *   and torn down cleanly on re-render or unmount.
 * - Announces clipboard copy outcomes through a single `sr-only` polite live
 *   region, clearing and re-emitting repeated identical messages so assistive
 *   technology announces consecutive clicks reliably.
 */

import { createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { renderMarkdownToSafeHtml } from "../markdown.ts";
import { copyToClipboard, enhanceMarkdownContainer } from "../markdown-enhance.ts";

export interface MarkdownViewProps {
  readonly markdown: string;
  readonly isComment: boolean;
}

const REANNOUNCE_DELAY_MS = 20;

export function MarkdownView(props: MarkdownViewProps) {
  const safeHtml = createMemo(() =>
    renderMarkdownToSafeHtml(props.markdown, { isComment: props.isComment }),
  );
  const [announcement, setAnnouncement] = createSignal("");

  let containerElement: HTMLDivElement | undefined;
  let pendingAnnouncementTimer: ReturnType<typeof setTimeout> | null = null;

  const clearPendingAnnouncementTimer = (): void => {
    if (pendingAnnouncementTimer !== null) {
      clearTimeout(pendingAnnouncementTimer);
      pendingAnnouncementTimer = null;
    }
  };

  const announce = (message: string): void => {
    clearPendingAnnouncementTimer();
    if (announcement() === message) {
      setAnnouncement("");
      pendingAnnouncementTimer = setTimeout(() => {
        pendingAnnouncementTimer = null;
        setAnnouncement(message);
      }, REANNOUNCE_DELAY_MS);
      return;
    }
    setAnnouncement(message);
  };

  onCleanup(clearPendingAnnouncementTimer);

  createEffect(
    () => safeHtml(),
    () => {
      if (containerElement === undefined) {
        return;
      }
      const cleanupEnhancements = enhanceMarkdownContainer(containerElement, {
        copyText: copyToClipboard,
        onAnnounce: announce,
      });
      return () => {
        cleanupEnhancements();
        clearPendingAnnouncementTimer();
      };
    },
  );

  return (
    <div>
      <div
        class={["markdown-body", { "markdown-body-compact": props.isComment }]}
        innerHTML={safeHtml()}
        ref={(element) => {
          containerElement = element;
        }}
      />
      <span aria-atomic="true" aria-live="polite" class="sr-only" lang="en" role="status">
        {announcement()}
      </span>
    </div>
  );
}
