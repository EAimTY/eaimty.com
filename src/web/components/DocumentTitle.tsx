/**
 * Document title synchronization and accessible SPA route announcer.
 *
 * # Contracts
 * - `DocumentTitle` updates `document.title` whenever a route mounts, navigates, or resolves its final title, and publishes the settled title revision to the module-local announcer signal.
 * - `RouteAnnouncer` is mounted once in `Layout` inside the router tree and renders a visually hidden polite `role="status"` live region (`aria-atomic="true"`).
 * - On initial document load (including async initial routes that settle after mount), `document.title` updates silently without emitting a redundant screen-reader announcement.
 * - After any client-side SPA `location.pathname` change, `RouteAnnouncer` clears stale live-region text while the destination loads and announces the settled route title once it commits, including when returning to a previously visited title or navigating between routes that share the same title (such as consecutive 404 routes).
 *
 * # Invariants
 * - A stale title from an outgoing route is never announced during a pending navigation; only a title revision committed after the pathname change is announced.
 * - Re-announcing an identical title string clears the live region first and commits the text on the next animation frame so assistive technologies observe a DOM mutation; any pending frame is cancelled on subsequent navigations or disposal.
 */

import { useInRouter, useLocation } from "@solidjs/router";
import { createEffect, createSignal } from "solid-js";

export interface DocumentTitleProps {
  readonly title: string;
}

interface SettledTitle {
  readonly title: string;
  readonly revision: number;
}

interface DocumentTitleState {
  readonly pathname: string | null;
  readonly title: string;
}

interface AnnouncerState {
  readonly pathname: string;
  readonly settled: SettledTitle | null;
}

let nextTitleRevision = 0;
const [settledTitle, setSettledTitle] = createSignal<SettledTitle | null>(null);

export function DocumentTitle(props: DocumentTitleProps) {
  const location = useInRouter() ? useLocation() : null;

  createEffect<DocumentTitleState>(
    (previous) => {
      const pathname = location === null ? null : location.pathname;
      const title = props.title;
      if (previous !== undefined && previous.pathname === pathname && previous.title === title) {
        return previous;
      }
      return { pathname, title };
    },
    ({ title }) => {
      document.title = title;
      nextTitleRevision += 1;
      setSettledTitle({ title, revision: nextTitleRevision });
    },
  );

  return null;
}

export function RouteAnnouncer() {
  const location = useLocation();
  const [announcement, setAnnouncement] = createSignal("");
  let hasNavigated = false;
  let lastAnnouncedTitle = "";

  createEffect<AnnouncerState>(
    (previous) => {
      const pathname = location.pathname;
      const settled = settledTitle();
      if (
        previous !== undefined &&
        previous.pathname === pathname &&
        previous.settled === settled
      ) {
        return previous;
      }
      return { pathname, settled };
    },
    (current, previous) => {
      if (previous === undefined) {
        return;
      }

      const hasPathnameChanged = current.pathname !== previous.pathname;
      if (hasPathnameChanged) {
        hasNavigated = true;
      }

      if (!hasNavigated) {
        return;
      }

      const settled = current.settled;
      const previousRevision = previous.settled?.revision ?? null;
      if (settled === null || settled.revision === previousRevision) {
        if (hasPathnameChanged) {
          setAnnouncement("");
        }
        return;
      }

      const nextTitle = settled.title;
      if (nextTitle.length === 0) {
        return;
      }

      if (nextTitle === lastAnnouncedTitle) {
        setAnnouncement("");
        const frameId = requestAnimationFrame(() => {
          setAnnouncement(nextTitle);
        });
        return () => {
          cancelAnimationFrame(frameId);
        };
      }

      lastAnnouncedTitle = nextTitle;
      setAnnouncement(nextTitle);
    },
  );

  return (
    <div aria-atomic="true" aria-live="polite" class="sr-only" role="status">
      {announcement()}
    </div>
  );
}
