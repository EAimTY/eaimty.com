import { createMemo } from "solid-js";
import { renderMarkdownToSafeHtml } from "../markdown.ts";

export interface MarkdownViewProps {
  readonly markdown: string;
  readonly isComment: boolean;
}

export function MarkdownView(props: MarkdownViewProps) {
  const safeHtml = createMemo(() =>
    renderMarkdownToSafeHtml(props.markdown, { isComment: props.isComment }),
  );

  return (
    <div
      class={["markdown-body", { "markdown-body-compact": props.isComment }]}
      innerHTML={safeHtml()}
    />
  );
}
