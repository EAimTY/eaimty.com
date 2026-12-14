import { useLocation, useParams } from "@solidjs/router";
import { createMemo, Match, Switch } from "solid-js";
import { isValidPageSlug, isValidYear } from "../../shared/site.ts";
import { NotFoundPage } from "./NotFoundPage.tsx";
import { PageView } from "./PageView.tsx";
import { YearPage } from "./YearPage.tsx";

type SegmentTarget =
  | { readonly kind: "year"; readonly year: string }
  | { readonly kind: "page"; readonly slug: string }
  | { readonly kind: "not-found" };

type SegmentRouteParams = {
  readonly segment: string | undefined;
};

export function SegmentPage() {
  const params = useParams<SegmentRouteParams>();
  const location = useLocation();

  const target = createMemo<SegmentTarget>(() => {
    if (location.pathname.endsWith("/")) {
      return { kind: "not-found" };
    }

    const rawSegment = params.segment;
    if (rawSegment === undefined) {
      return { kind: "not-found" };
    }
    if (isValidYear(rawSegment)) {
      return { kind: "year", year: rawSegment };
    }
    if (isValidPageSlug(rawSegment)) {
      return { kind: "page", slug: rawSegment };
    }

    return { kind: "not-found" };
  });

  const yearTarget = createMemo(() => {
    const current = target();
    return current.kind === "year" ? current.year : null;
  });

  const pageTarget = createMemo(() => {
    const current = target();
    return current.kind === "page" ? current.slug : null;
  });

  return (
    <Switch fallback={<NotFoundPage />}>
      <Match when={yearTarget()}>{(year) => <YearPage year={year()} />}</Match>
      <Match when={pageTarget()}>{(slug) => <PageView slug={slug()} />}</Match>
    </Switch>
  );
}
