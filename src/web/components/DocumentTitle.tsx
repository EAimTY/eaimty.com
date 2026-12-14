import { createEffect } from "solid-js";

export interface DocumentTitleProps {
  readonly title: string;
}

export function DocumentTitle(props: DocumentTitleProps) {
  createEffect(
    () => props.title,
    (nextTitle) => {
      document.title = nextTitle;
    },
  );

  return null;
}
