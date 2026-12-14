/**
 * GitHub GraphQL, REST, and OAuth client for reading blog content/comments and authenticating comment authors.
 *
 * # Contracts
 * - `fetchPostsFromGitHub` and `fetchPagesFromGitHub` execute independent cursor-paginated GitHub GraphQL queries over `OPEN` issues labeled `post` and `page`, respectively, validating external GitHub wire structure with lightweight Valibot schemas and human-edited Issue frontmatter via `parsePostIssueBody` / `parsePageIssueBody`.
 * - `fetchGitHubCommentsForIssue` cursor-paginates issue comments (permitting empty GitHub comment bodies) and maps deleted (`author: null`) users to GitHub's canonical `ghost` profile.
 * - `mergeAndSortComments` combines legacy frontmatter comments (`legacy-{i}`) and live GitHub comments (`github-{id}`), sorted chronologically ascending with deterministic tie-breaking (`legacy` before `github`, then `id`).
 * - `createGitHubComment`, `fetchGitHubUser`, and `exchangeOAuthCode` talk to GitHub REST / OAuth endpoints using lightweight structural Valibot validation on wire responses.
 * - `splitGitHubRepo` parses the operator-configured `GITHUB_REPO` binding (`<owner>/<name>`) on demand without per-request middleware, and outbound requests identify themselves via `User-Agent` from `SITE_DOMAIN`.
 * - `StoredPost` and `StoredPage` are compile-time internal dataset types cached in edge storage without runtime re-validation.
 *
 * # Ordering & Integrity Invariants
 * - Posts are sorted descending by `date`, then descending by `issueNumber`.
 * - Pages are sorted ascending by `weight`, then ascending by `issueNumber`.
 * - Any issue carrying both `post` and `page` labels, any duplicate post `(year, slug)`, and any duplicate page `slug` fail fast with `ContentIntegrityError`.
 *
 * # Error Semantics
 * - `GitHubAuthError`: visitor token rejected with HTTP 401 on authenticated mutations.
 * - `GitHubApiError`: non-OK HTTP responses, GraphQL top-level `errors`, missing repositories/issues, OAuth error payloads, or invalid upstream JSON shapes, carrying an HTTP `status` code and never leaking secrets.
 * - `ContentIntegrityError`: content invariant violations across issues.
 */

import * as valibot from "valibot";
import {
  type AuthUser,
  type CommentItem,
  type CommentUser,
  type LegacyComment,
  type PageDetail,
  type PostDetail,
  parsePageIssueBody,
  parsePostIssueBody,
} from "../shared/index.ts";

const GITHUB_GRAPHQL_URL = "https://api.github.com/graphql";
const GITHUB_REST_API_ORIGIN = "https://api.github.com";
const GITHUB_OAUTH_TOKEN_URL = "https://github.com/login/oauth/access_token";

function buildGitHubHeaders(siteDomain: string): Readonly<Record<string, string>> {
  return {
    Accept: "application/vnd.github+json",
    "User-Agent": siteDomain,
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

const GITHUB_GHOST_USER: CommentUser = {
  login: "ghost",
  avatarUrl: "https://avatars.githubusercontent.com/u/10137?v=4",
  htmlUrl: "https://github.com/ghost",
};

const NonEmptyStringSchema = valibot.pipe(valibot.string(), valibot.minLength(1));
const PositiveIntegerSchema = valibot.pipe(
  valibot.number(),
  valibot.integer(),
  valibot.minValue(1),
);

const POSTS_GRAPHQL_QUERY = `query FetchPosts($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    issues(states: [OPEN], labels: ["post"], first: 100, after: $cursor) {
      nodes {
        number
        title
        body
        labels(first: 20) {
          nodes {
            name
          }
        }
      }
      pageInfo {
        hasNextPage
        endCursor
      }
    }
  }
}`;

const PAGES_GRAPHQL_QUERY = `query FetchPages($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    issues(states: [OPEN], labels: ["page"], first: 100, after: $cursor) {
      nodes {
        number
        title
        body
        labels(first: 20) {
          nodes {
            name
          }
        }
      }
      pageInfo {
        hasNextPage
        endCursor
      }
    }
  }
}`;

const ISSUE_COMMENTS_GRAPHQL_QUERY = `query FetchIssueComments($owner: String!, $name: String!, $issueNumber: Int!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    issue(number: $issueNumber) {
      comments(first: 100, after: $cursor) {
        nodes {
          databaseId
          id
          createdAt
          body
          author {
            login
            avatarUrl
            url
          }
        }
        pageInfo {
          hasNextPage
          endCursor
        }
      }
    }
  }
}`;

const GraphQlErrorItemSchema = valibot.object({
  message: valibot.string(),
});

const GraphQlPageInfoSchema = valibot.object({
  hasNextPage: valibot.boolean(),
  endCursor: valibot.nullable(valibot.string()),
});

const GraphQlLabelNodeSchema = valibot.object({
  name: valibot.string(),
});

const GraphQlIssueNodeSchema = valibot.object({
  number: PositiveIntegerSchema,
  title: NonEmptyStringSchema,
  body: valibot.string(),
  labels: valibot.nullable(
    valibot.object({
      nodes: valibot.nullable(valibot.array(valibot.nullable(GraphQlLabelNodeSchema))),
    }),
  ),
});

const GraphQlIssuesPayloadSchema = valibot.object({
  data: valibot.object({
    repository: valibot.nullable(
      valibot.object({
        issues: valibot.object({
          nodes: valibot.nullable(valibot.array(valibot.nullable(GraphQlIssueNodeSchema))),
          pageInfo: GraphQlPageInfoSchema,
        }),
      }),
    ),
  }),
});

const GraphQlCommentAuthorSchema = valibot.object({
  login: NonEmptyStringSchema,
  avatarUrl: valibot.string(),
  url: valibot.string(),
});

const GraphQlCommentNodeSchema = valibot.object({
  databaseId: valibot.nullable(valibot.pipe(valibot.number(), valibot.integer())),
  id: NonEmptyStringSchema,
  createdAt: valibot.string(),
  body: valibot.string(),
  author: valibot.nullable(GraphQlCommentAuthorSchema),
});

const GraphQlCommentsPayloadSchema = valibot.object({
  data: valibot.object({
    repository: valibot.nullable(
      valibot.object({
        issue: valibot.nullable(
          valibot.object({
            comments: valibot.object({
              nodes: valibot.nullable(valibot.array(valibot.nullable(GraphQlCommentNodeSchema))),
              pageInfo: GraphQlPageInfoSchema,
            }),
          }),
        ),
      }),
    ),
  }),
});

const RestCommentUserSchema = valibot.object({
  login: NonEmptyStringSchema,
  avatar_url: valibot.string(),
  html_url: valibot.string(),
});

const RestCommentResponseSchema = valibot.object({
  id: PositiveIntegerSchema,
  created_at: valibot.string(),
  body: valibot.string(),
  user: valibot.nullable(RestCommentUserSchema),
});

const RestUserResponseSchema = valibot.object({
  login: NonEmptyStringSchema,
  avatar_url: valibot.string(),
  html_url: valibot.string(),
});

const OAuthErrorResponseSchema = valibot.object({
  error: NonEmptyStringSchema,
  error_description: valibot.optional(valibot.string()),
});

const OAuthTokenResponseSchema = valibot.object({
  access_token: NonEmptyStringSchema,
});

export type FetchFn = typeof fetch;

export interface GitHubRepoEnv {
  readonly GITHUB_REPO: string;
  readonly SITE_DOMAIN: string;
}

export interface GitHubServerEnv extends GitHubRepoEnv {
  readonly GITHUB_TOKEN: string;
}

export interface GitHubOAuthEnv {
  readonly GITHUB_APP_CLIENT_ID: string;
  readonly GITHUB_APP_CLIENT_SECRET: string;
  readonly SITE_DOMAIN: string;
}

export class GitHubApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "GitHubApiError";
    this.status = status;
  }
}

export class GitHubAuthError extends Error {
  readonly status: number;

  constructor(message: string, status: number = 401) {
    super(message);
    this.name = "GitHubAuthError";
    this.status = status;
  }
}

export class ContentIntegrityError extends Error {
  readonly issueNumber: number | null;

  constructor(message: string, issueNumber: number | null = null) {
    super(message);
    this.name = "ContentIntegrityError";
    this.issueNumber = issueNumber;
  }
}

export type StoredPost = PostDetail & {
  readonly legacyComments: readonly LegacyComment[];
};

export type StoredPage = PageDetail;

export type FetchGitHubUserResult =
  | { readonly ok: true; readonly user: AuthUser }
  | { readonly ok: false; readonly isUnauthorized: boolean };

type GraphQlIssueNode = valibot.InferOutput<typeof GraphQlIssueNodeSchema>;

const defaultFetch: FetchFn = (input, init) => globalThis.fetch(input, init);

export function splitGitHubRepo(githubRepo: string): {
  readonly repoOwner: string;
  readonly repoName: string;
} {
  const slashIndex = githubRepo.indexOf("/");
  if (
    slashIndex <= 0 ||
    slashIndex === githubRepo.length - 1 ||
    githubRepo.indexOf("/", slashIndex + 1) !== -1
  ) {
    throw new Error('Invalid GITHUB_REPO binding: expected "<owner>/<name>"');
  }
  return {
    repoOwner: githubRepo.slice(0, slashIndex),
    repoName: githubRepo.slice(slashIndex + 1),
  };
}

function isNonArrayObject(value: unknown): value is object {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cancelResponseBody(response: Response): void {
  if (response.body !== null) {
    void response.body.cancel().catch(() => undefined);
  }
}

function formatValidationIssues(issues: readonly valibot.BaseIssue<unknown>[]): string {
  return issues
    .map((issue) => {
      const pathPrefix =
        issue.path !== undefined && issue.path.length > 0
          ? `${issue.path.map((segment) => String(segment.key)).join(".")}: `
          : "";
      return `${pathPrefix}${issue.message}`;
    })
    .join("; ");
}

async function parseJsonResponseBody(response: Response, contextLabel: string): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    throw new GitHubApiError(`${contextLabel} returned invalid JSON`, 502);
  }
}

function assertNoGraphQlErrors(payload: unknown): void {
  if (!isNonArrayObject(payload)) {
    throw new GitHubApiError("GitHub GraphQL response must be a JSON object", 502);
  }

  if (!("errors" in payload)) {
    return;
  }

  const rawErrors = payload.errors;
  if (rawErrors === undefined || rawErrors === null) {
    return;
  }

  const parsedErrors = valibot.safeParse(valibot.array(GraphQlErrorItemSchema), rawErrors);
  if (!parsedErrors.success) {
    throw new GitHubApiError("GitHub GraphQL response contained malformed errors payload", 502);
  }

  if (parsedErrors.output.length > 0) {
    const messages = parsedErrors.output.map((entry) => entry.message).join("; ");
    throw new GitHubApiError(`GitHub GraphQL error: ${messages}`, 502);
  }
}

async function executeGraphQlQuery<
  TSchema extends valibot.BaseSchema<unknown, unknown, valibot.BaseIssue<unknown>>,
>(
  githubToken: string,
  siteDomain: string,
  query: string,
  variables: Readonly<Record<string, unknown>>,
  schema: TSchema,
  fetchFn: FetchFn,
): Promise<valibot.InferOutput<TSchema>> {
  const response = await fetchFn(GITHUB_GRAPHQL_URL, {
    method: "POST",
    headers: {
      ...buildGitHubHeaders(siteDomain),
      Authorization: `Bearer ${githubToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ query, variables }),
  });

  if (!response.ok) {
    cancelResponseBody(response);
    throw new GitHubApiError(
      `GitHub GraphQL request failed with HTTP ${response.status}`,
      response.status,
    );
  }

  const rawPayload = await parseJsonResponseBody(response, "GitHub GraphQL response");
  assertNoGraphQlErrors(rawPayload);

  const parsed = valibot.safeParse(schema, rawPayload);
  if (!parsed.success) {
    throw new GitHubApiError(
      `GitHub GraphQL payload validation failed (${formatValidationIssues(parsed.issues)})`,
      502,
    );
  }

  return parsed.output;
}

function advanceCursor(
  pageInfo: { readonly hasNextPage: boolean; readonly endCursor: string | null },
  previousCursor: string | null,
): string | null {
  if (!pageInfo.hasNextPage) {
    return null;
  }
  if (pageInfo.endCursor === null || pageInfo.endCursor.length === 0) {
    throw new GitHubApiError(
      "GitHub GraphQL pagination returned hasNextPage=true without endCursor",
      502,
    );
  }
  if (pageInfo.endCursor === previousCursor) {
    throw new GitHubApiError("GitHub GraphQL pagination returned a repeated endCursor", 502);
  }
  return pageInfo.endCursor;
}

function hasLabel(issue: GraphQlIssueNode, targetLabel: string): boolean {
  const nodes = issue.labels?.nodes;
  if (nodes === undefined || nodes === null) {
    return false;
  }
  const normalizedTarget = targetLabel.toLowerCase();
  return nodes.some((label) => label !== null && label.name.toLowerCase() === normalizedTarget);
}

async function fetchLabeledIssues(
  env: GitHubServerEnv,
  query: string,
  fetchFn: FetchFn,
): Promise<GraphQlIssueNode[]> {
  const { repoOwner, repoName } = splitGitHubRepo(env.GITHUB_REPO);
  const collectedIssues: GraphQlIssueNode[] = [];
  let cursor: string | null = null;
  let hasNextPage = true;

  while (hasNextPage) {
    const payload = await executeGraphQlQuery(
      env.GITHUB_TOKEN,
      env.SITE_DOMAIN,
      query,
      { owner: repoOwner, name: repoName, cursor },
      GraphQlIssuesPayloadSchema,
      fetchFn,
    );

    const repository = payload.data.repository;
    if (repository === null) {
      throw new GitHubApiError(`GitHub repository ${repoOwner}/${repoName} not found`, 404);
    }

    const nodes = repository.issues.nodes ?? [];
    for (const node of nodes) {
      if (node !== null) {
        collectedIssues.push(node);
      }
    }

    const nextCursor = advanceCursor(repository.issues.pageInfo, cursor);
    hasNextPage = nextCursor !== null;
    cursor = nextCursor;
  }

  return collectedIssues;
}

export async function fetchPostsFromGitHub(
  env: GitHubServerEnv,
  fetchFn: FetchFn = defaultFetch,
): Promise<StoredPost[]> {
  const issueNodes = await fetchLabeledIssues(env, POSTS_GRAPHQL_QUERY, fetchFn);
  const seenRoutes = new Map<string, number>();
  const posts: StoredPost[] = [];

  for (const node of issueNodes) {
    if (hasLabel(node, "page")) {
      throw new ContentIntegrityError(
        `Issue #${node.number} carries both "post" and "page" labels`,
        node.number,
      );
    }

    const parsedIssue = parsePostIssueBody(node.body, node.number);
    const year = parsedIssue.frontmatter.date.slice(0, 4);
    const routeKey = `${year}/${parsedIssue.frontmatter.slug}`;
    const existingIssueNumber = seenRoutes.get(routeKey);
    if (existingIssueNumber !== undefined) {
      throw new ContentIntegrityError(
        `Duplicate post route "/${routeKey}" on issues #${existingIssueNumber} and #${node.number}`,
        node.number,
      );
    }
    seenRoutes.set(routeKey, node.number);

    posts.push({
      issueNumber: node.number,
      title: node.title,
      date: parsedIssue.frontmatter.date,
      year,
      slug: parsedIssue.frontmatter.slug,
      body: parsedIssue.body,
      legacyComments: parsedIssue.frontmatter.legacy_comments,
    });
  }

  posts.sort((left, right) => {
    if (left.date !== right.date) {
      return left.date > right.date ? -1 : 1;
    }
    return right.issueNumber - left.issueNumber;
  });

  return posts;
}

export async function fetchPagesFromGitHub(
  env: GitHubServerEnv,
  fetchFn: FetchFn = defaultFetch,
): Promise<StoredPage[]> {
  const issueNodes = await fetchLabeledIssues(env, PAGES_GRAPHQL_QUERY, fetchFn);
  const seenSlugs = new Map<string, number>();
  const pages: StoredPage[] = [];

  for (const node of issueNodes) {
    if (hasLabel(node, "post")) {
      throw new ContentIntegrityError(
        `Issue #${node.number} carries both "post" and "page" labels`,
        node.number,
      );
    }

    const parsedIssue = parsePageIssueBody(node.body, node.number);
    const slug = parsedIssue.frontmatter.slug;
    const existingIssueNumber = seenSlugs.get(slug);
    if (existingIssueNumber !== undefined) {
      throw new ContentIntegrityError(
        `Duplicate page slug "/${slug}" on issues #${existingIssueNumber} and #${node.number}`,
        node.number,
      );
    }
    seenSlugs.set(slug, node.number);

    pages.push({
      issueNumber: node.number,
      title: node.title,
      slug,
      weight: parsedIssue.frontmatter.weight,
      body: parsedIssue.body,
    });
  }

  pages.sort((left, right) => {
    if (left.weight !== right.weight) {
      return left.weight - right.weight;
    }
    return left.issueNumber - right.issueNumber;
  });

  return pages;
}

export async function fetchGitHubCommentsForIssue(
  env: GitHubServerEnv,
  issueNumber: number,
  fetchFn: FetchFn = defaultFetch,
): Promise<CommentItem[]> {
  const { repoOwner, repoName } = splitGitHubRepo(env.GITHUB_REPO);
  const comments: CommentItem[] = [];
  let cursor: string | null = null;
  let hasNextPage = true;

  while (hasNextPage) {
    const payload = await executeGraphQlQuery(
      env.GITHUB_TOKEN,
      env.SITE_DOMAIN,
      ISSUE_COMMENTS_GRAPHQL_QUERY,
      { owner: repoOwner, name: repoName, issueNumber, cursor },
      GraphQlCommentsPayloadSchema,
      fetchFn,
    );

    const repository = payload.data.repository;
    if (repository === null) {
      throw new GitHubApiError(`GitHub repository ${repoOwner}/${repoName} not found`, 404);
    }

    const issue = repository.issue;
    if (issue === null) {
      throw new GitHubApiError(
        `GitHub issue #${issueNumber} not found in ${repoOwner}/${repoName}`,
        404,
      );
    }

    const nodes = issue.comments.nodes ?? [];
    for (const node of nodes) {
      if (node === null) {
        continue;
      }
      const user: CommentUser =
        node.author === null
          ? GITHUB_GHOST_USER
          : {
              login: node.author.login,
              avatarUrl: node.author.avatarUrl,
              htmlUrl: node.author.url,
            };

      comments.push({
        id: `github-${node.databaseId ?? node.id}`,
        source: "github",
        user,
        createdAt: node.createdAt,
        body: node.body,
      });
    }

    const nextCursor = advanceCursor(issue.comments.pageInfo, cursor);
    hasNextPage = nextCursor !== null;
    cursor = nextCursor;
  }

  return comments;
}

export function mergeAndSortComments(
  legacyComments: readonly LegacyComment[],
  githubComments: readonly CommentItem[],
): CommentItem[] {
  const mappedLegacy: CommentItem[] = legacyComments.map((comment, index) => ({
    id: `legacy-${index}`,
    source: "legacy",
    user: {
      login: comment.user.login,
      avatarUrl: comment.user.avatar_url,
      htmlUrl: comment.user.html_url,
    },
    createdAt: comment.created_at,
    body: comment.body,
  }));

  const merged: CommentItem[] = [...mappedLegacy, ...githubComments];
  merged.sort((left, right) => {
    const leftTimestamp = Date.parse(left.createdAt);
    const rightTimestamp = Date.parse(right.createdAt);
    if (leftTimestamp !== rightTimestamp) {
      return leftTimestamp - rightTimestamp;
    }
    if (left.source !== right.source) {
      return left.source === "legacy" ? -1 : 1;
    }
    if (left.id === right.id) {
      return 0;
    }
    return left.id < right.id ? -1 : 1;
  });

  return merged;
}

export async function createGitHubComment(
  env: GitHubRepoEnv,
  userAccessToken: string,
  issueNumber: number,
  body: string,
  fetchFn: FetchFn = defaultFetch,
): Promise<CommentItem> {
  const { repoOwner, repoName } = splitGitHubRepo(env.GITHUB_REPO);
  const endpoint = `${GITHUB_REST_API_ORIGIN}/repos/${encodeURIComponent(repoOwner)}/${encodeURIComponent(repoName)}/issues/${issueNumber}/comments`;
  const response = await fetchFn(endpoint, {
    method: "POST",
    headers: {
      ...buildGitHubHeaders(env.SITE_DOMAIN),
      Authorization: `Bearer ${userAccessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ body }),
  });

  if (response.status === 401) {
    cancelResponseBody(response);
    throw new GitHubAuthError("GitHub rejected visitor access token while creating comment", 401);
  }

  if (response.status !== 201) {
    cancelResponseBody(response);
    throw new GitHubApiError(
      `GitHub comment creation failed with HTTP ${response.status}`,
      response.status,
    );
  }

  const rawPayload = await parseJsonResponseBody(response, "GitHub comment creation response");
  const parsed = valibot.safeParse(RestCommentResponseSchema, rawPayload);
  if (!parsed.success) {
    throw new GitHubApiError(
      `GitHub comment creation response validation failed (${formatValidationIssues(parsed.issues)})`,
      502,
    );
  }

  const comment = parsed.output;
  const user: CommentUser =
    comment.user === null
      ? GITHUB_GHOST_USER
      : {
          login: comment.user.login,
          avatarUrl: comment.user.avatar_url,
          htmlUrl: comment.user.html_url,
        };

  return {
    id: `github-${comment.id}`,
    source: "github",
    user,
    createdAt: comment.created_at,
    body: comment.body,
  };
}

export async function fetchGitHubUser(
  userAccessToken: string,
  siteDomain: string,
  fetchFn: FetchFn = defaultFetch,
): Promise<FetchGitHubUserResult> {
  let response: Response;
  try {
    response = await fetchFn(`${GITHUB_REST_API_ORIGIN}/user`, {
      method: "GET",
      headers: {
        ...buildGitHubHeaders(siteDomain),
        Authorization: `Bearer ${userAccessToken}`,
      },
    });
  } catch {
    return { ok: false, isUnauthorized: false };
  }

  if (response.status === 401) {
    cancelResponseBody(response);
    return { ok: false, isUnauthorized: true };
  }

  if (response.status !== 200) {
    cancelResponseBody(response);
    return { ok: false, isUnauthorized: false };
  }

  let rawPayload: unknown;
  try {
    rawPayload = await response.json();
  } catch {
    return { ok: false, isUnauthorized: false };
  }

  const parsed = valibot.safeParse(RestUserResponseSchema, rawPayload);
  if (!parsed.success) {
    return { ok: false, isUnauthorized: false };
  }

  return {
    ok: true,
    user: {
      login: parsed.output.login,
      avatarUrl: parsed.output.avatar_url,
      htmlUrl: parsed.output.html_url,
    },
  };
}

export async function exchangeOAuthCode(
  env: GitHubOAuthEnv,
  code: string,
  redirectUri: string,
  fetchFn: FetchFn = defaultFetch,
): Promise<string> {
  const response = await fetchFn(GITHUB_OAUTH_TOKEN_URL, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": env.SITE_DOMAIN,
    },
    body: JSON.stringify({
      client_id: env.GITHUB_APP_CLIENT_ID,
      client_secret: env.GITHUB_APP_CLIENT_SECRET,
      code,
      redirect_uri: redirectUri,
    }),
  });

  if (!response.ok) {
    cancelResponseBody(response);
    throw new GitHubApiError(
      `GitHub OAuth token exchange failed with HTTP ${response.status}`,
      response.status,
    );
  }

  const rawPayload = await parseJsonResponseBody(response, "GitHub OAuth token exchange response");
  const errorResult = valibot.safeParse(OAuthErrorResponseSchema, rawPayload);
  if (errorResult.success) {
    const description = errorResult.output.error_description;
    const suffix = description !== undefined && description.length > 0 ? `: ${description}` : "";
    throw new GitHubApiError(`GitHub OAuth error (${errorResult.output.error})${suffix}`, 401);
  }

  const tokenResult = valibot.safeParse(OAuthTokenResponseSchema, rawPayload);
  if (!tokenResult.success) {
    throw new GitHubApiError(
      "GitHub OAuth token exchange response missing valid access_token",
      502,
    );
  }

  return tokenResult.output.access_token;
}
