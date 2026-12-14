/**
 * Retro-terminal loading indicator with blinking underscore cursor.
 *
 * # Contracts
 * - Block mode (`isInline === false`) renders a polite `role="status"` paragraph for page/section loading boundaries.
 * - Inline mode (`isInline === true`) renders a compact inline `<span>` suitable for navigation slots without creating nested status landmarks.
 * - The trailing underscore cursor is marked `aria-hidden="true"` so assistive technologies announce only `props.message`.
 */

import { Show } from "solid-js";

export interface LoadingIndicatorProps {
  readonly message: string;
  readonly isInline: boolean;
}

export function LoadingIndicator(props: LoadingIndicatorProps) {
  return (
    <Show
      fallback={
        <p aria-live="polite" class="py-6 font-mono text-sm text-ink-muted" lang="en" role="status">
          {props.message}
          <span aria-hidden="true" class="terminal-cursor">
            _
          </span>
        </p>
      }
      when={props.isInline}
    >
      <span class="inline-flex items-center font-mono text-xs text-ink-muted" lang="en">
        {props.message}
        <span aria-hidden="true" class="terminal-cursor">
          _
        </span>
      </span>
    </Show>
  );
}
