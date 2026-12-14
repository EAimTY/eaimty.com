/**
 * Unit tests for the GitHub Issue HTML-comment JSON frontmatter protocol.
 *
 * # Coverage
 * - Lossless post and page serialization and parsing, including CRLF input normalization and empty Markdown bodies.
 * - Compact 5-line post frontmatter layout with single-line `legacy_comments`.
 * - Escaping of `--`, `---`, `----`, `--->`, and `<!--more-->` sequences so serialized frontmatter JSON never contains `--`.
 * - Strict parser rejection of missing, misplaced, malformed, or schema-invalid headers with `IssueProtocolError` carrying the issue number and reason.
 */

import { describe, expect, it } from "vitest";
import {
  IssueProtocolError,
  type PageFrontmatter,
  type PostFrontmatter,
  parsePageIssueBody,
  parsePostIssueBody,
  serializePageIssueBody,
  serializePostIssueBody,
} from "./index.ts";

function buildSamplePostFrontmatter(overrides: Partial<PostFrontmatter> = {}): PostFrontmatter {
  return {
    date: "2024-02-29",
    slug: "leap-year-notes",
    legacy_comments: [
      {
        user: {
          login: "alice",
          avatar_url: "https://secure.gravatar.com/avatar/abc?d=retro",
          html_url: "http://alice.example.com",
        },
        created_at: "2024-02-29T12:00:00Z",
        body: "First comment",
      },
      {
        user: {
          login: "bob",
          avatar_url: "https://secure.gravatar.com/avatar/def?d=retro",
          html_url: null,
        },
        created_at: "2024-02-29T13:30:00Z",
        body: "Second comment",
      },
    ],
    ...overrides,
  };
}

describe("serializePostIssueBody and parsePostIssueBody", () => {
  it("formats post frontmatter as a compact 5-line JSON block and round-trips losslessly", () => {
    const frontmatter = buildSamplePostFrontmatter();
    const markdownBody = "# Title\n\nParagraph with <!-- inline note --> comment.";

    const serialized = serializePostIssueBody(frontmatter, markdownBody);
    const lines = serialized.split("\n");

    expect(lines[0]).toBe("<!--");
    expect(lines[1]).toBe("{");
    expect(lines[2]).toBe('  "date": "2024-02-29",');
    expect(lines[3]).toBe('  "slug": "leap-year-notes",');
    expect(lines[4]?.startsWith('  "legacy_comments": [')).toBe(true);
    expect(lines[5]).toBe("}");
    expect(lines[6]).toBe("-->");
    expect(lines[7]).toBe("");
    expect(lines[8]).toBe("# Title");

    const parsed = parsePostIssueBody(serialized, 42);
    expect(parsed).toEqual({
      frontmatter,
      body: markdownBody,
    });
  });

  it("escapes every -- sequence including --- and <!--more--> with zero remaining -- and lossless round-trip", () => {
    const trickyBodies = [
      "double -- dash",
      "triple --- dash",
      "quad ---- dash",
      "arrow ---> end",
      "before <!--more--> after",
      "escaped backslash \\-- sequence",
    ];
    const frontmatter = buildSamplePostFrontmatter({
      legacy_comments: trickyBodies.map((commentBody, index) => ({
        user: {
          login: `user-${index}`,
          avatar_url: "https://secure.gravatar.com/avatar/?d=retro",
          html_url: null,
        },
        created_at: `2024-02-29T10:00:0${index}Z`,
        body: commentBody,
      })),
    });

    const serialized = serializePostIssueBody(frontmatter, "Body text with --- horizontal rule");
    const closingMarkerIndex = serialized.indexOf("\n-->");
    expect(closingMarkerIndex).toBeGreaterThan(0);

    const headerJson = serialized.slice("<!--\n".length, closingMarkerIndex);
    expect(headerJson).not.toContain("--");
    expect(headerJson).toContain("\\u002d\\u002d");

    const parsed = parsePostIssueBody(serialized, 19);
    expect(parsed.frontmatter).toEqual(frontmatter);
    expect(parsed.body).toBe("Body text with --- horizontal rule");
  });

  it("normalizes CRLF line endings and strips leading blank lines and trailing whitespace cleanly", () => {
    const rawCrlf = [
      "<!--",
      "{",
      '  "date": "2024-05-01",',
      '  "slug": "crlf-test",',
      '  "legacy_comments": []',
      "}",
      "-->",
      "",
      "   ",
      "    const indentedCode = true;",
      "",
      "Final line.  ",
      "   ",
    ].join("\r\n");

    const parsed = parsePostIssueBody(rawCrlf, 7);
    expect(parsed.frontmatter).toEqual({
      date: "2024-05-01",
      slug: "crlf-test",
      legacy_comments: [],
    });
    expect(parsed.body).toBe("    const indentedCode = true;\n\nFinal line.");
  });

  it("handles empty bodies without trailing blank lines", () => {
    const frontmatter = buildSamplePostFrontmatter({ legacy_comments: [] });
    const serialized = serializePostIssueBody(frontmatter, "   \n\n  ");

    expect(serialized.endsWith("\n-->")).toBe(true);
    expect(parsePostIssueBody(serialized, 3)).toEqual({
      frontmatter,
      body: "",
    });
  });

  it("rejects missing, misplaced, syntactically invalid, and schema-invalid post headers", () => {
    const invalidBodies: readonly { readonly label: string; readonly raw: string }[] = [
      { label: "plain markdown", raw: "# No header here" },
      {
        label: "leading space before opening marker",
        raw: ' <!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[]}\n-->',
      },
      {
        label: "leading newline before opening marker",
        raw: '\n<!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[]}\n-->',
      },
      {
        label: "prose before opening marker",
        raw: 'Intro\n<!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[]}\n-->',
      },
      {
        label: "no newline after opening marker",
        raw: '<!-- {"date":"2024-01-01","slug":"a","legacy_comments":[]}\n-->',
      },
      {
        label: "missing closing marker",
        raw: '<!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[]}\n',
      },
      {
        label: "trailing content on closing marker line",
        raw: '<!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[]}\n--> extra',
      },
      { label: "malformed JSON", raw: "<!--\n{not json}\n-->" },
      {
        label: "invalid calendar date",
        raw: '<!--\n{"date":"2025-02-29","slug":"a","legacy_comments":[]}\n-->',
      },
      {
        label: "unknown frontmatter key",
        raw: '<!--\n{"date":"2024-01-01","slug":"a","legacy_comments":[],"extra":1}\n-->',
      },
      { label: "missing legacy_comments", raw: '<!--\n{"date":"2024-01-01","slug":"a"}\n-->' },
    ];

    for (const testCase of invalidBodies) {
      let caughtError: unknown = null;
      try {
        parsePostIssueBody(testCase.raw, 99);
      } catch (err) {
        caughtError = err;
      }
      expect(caughtError, testCase.label).toBeInstanceOf(IssueProtocolError);
      if (caughtError instanceof IssueProtocolError) {
        expect(caughtError.issueNumber).toBe(99);
        expect(caughtError.message).toContain("#99");
      }
    }
  });
});

describe("serializePageIssueBody and parsePageIssueBody", () => {
  it("serializes and parses page frontmatter cleanly", () => {
    const frontmatter: PageFrontmatter = { slug: "about", weight: 1 };
    const serialized = serializePageIssueBody(frontmatter, "About this blog.");

    expect(serialized).toBe(
      ["<!--", "{", '  "slug": "about",', '  "weight": 1', "}", "-->", "", "About this blog."].join(
        "\n",
      ),
    );
    expect(parsePageIssueBody(serialized, 100)).toEqual({
      frontmatter,
      body: "About this blog.",
    });
  });

  it("handles empty page body and rejects invalid page frontmatter on parse", () => {
    const frontmatter: PageFrontmatter = { slug: "friends", weight: 2 };
    const serialized = serializePageIssueBody(frontmatter, "");
    expect(serialized.endsWith("\n-->")).toBe(true);
    expect(parsePageIssueBody(serialized, 101)).toEqual({
      frontmatter,
      body: "",
    });

    expect(() =>
      parsePageIssueBody('<!--\n{"slug":"api","weight":1}\n-->\n\nReserved', 102),
    ).toThrow(IssueProtocolError);
    expect(() => parsePageIssueBody('<!--\n{"slug":"2024","weight":1}\n-->\n\nYear', 103)).toThrow(
      IssueProtocolError,
    );
    expect(() =>
      parsePageIssueBody('<!--\n{"slug":"about","weight":1.5}\n-->\n\nFloat', 104),
    ).toThrow(IssueProtocolError);
  });
});
