/**
 * Test-only Cloudflare Workers `HTMLRewriter` harness for running `renderHtmlShell` tests under Node.js Vitest when the native Workers `HTMLRewriter` global is absent.
 *
 * # Contracts
 * - `installTestHtmlRewriter()` installs `TestHtmlRewriter` on `globalThis.HTMLRewriter` only when `typeof HTMLRewriter !== "function"`, leaving native runtimes untouched.
 * - Supports the exact element selectors and mutations used by `src/worker/html.ts` (`html` via `setAttribute("lang", ...)`, `title` via `setInnerContent`, `meta[name="description"]` via `setAttribute("content", ...)`, and `head` via `append(..., { html: true })`) with HTML text/attribute escaping matching Workers `HTMLRewriter`.
 * - Tracks `transform()` invocations on the installed harness and restores `globalThis.HTMLRewriter` cleanly via `handle.restore()`.
 */

function escapeHtmlText(value: string): string {
  return value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function escapeHtmlAttribute(value: string): string {
  return escapeHtmlText(value).replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function createRewriteElement(
  tagName: string,
  callbacks: {
    readonly onSetInnerContent: (value: string, isHtml: boolean) => void;
    readonly onSetAttribute: (name: string, value: string) => void;
    readonly onAppend: (value: string, isHtml: boolean) => void;
  },
): Element {
  const emptyAttributes: string[][] = [];
  const element: Element = {
    tagName,
    attributes: emptyAttributes[Symbol.iterator](),
    removed: false,
    namespaceURI: "http://www.w3.org/1999/xhtml",
    getAttribute(): string | null {
      return null;
    },
    hasAttribute(): boolean {
      return false;
    },
    setAttribute(name: string, value: string): Element {
      callbacks.onSetAttribute(name, value);
      return element;
    },
    removeAttribute(): Element {
      return element;
    },
    before(): Element {
      return element;
    },
    after(): Element {
      return element;
    },
    prepend(): Element {
      return element;
    },
    append(content: string | ReadableStream | Response, options?: ContentOptions): Element {
      if (typeof content === "string") {
        callbacks.onAppend(content, options?.html === true);
      }
      return element;
    },
    replace(): Element {
      return element;
    },
    remove(): Element {
      return element;
    },
    removeAndKeepContent(): Element {
      return element;
    },
    setInnerContent(
      content: string | ReadableStream | Response,
      options?: ContentOptions,
    ): Element {
      if (typeof content === "string") {
        callbacks.onSetInnerContent(content, options?.html === true);
      }
      return element;
    },
    onEndTag(): void {
      // No-op in minimal test harness.
    },
  };
  return element;
}

async function applySelectorRewrite(
  html: string,
  selector: string,
  handler: (element: Element) => void | Promise<void>,
): Promise<string> {
  if (selector === "html") {
    let nextLang: string | null = null;
    const element = createRewriteElement("html", {
      onSetInnerContent() {},
      onSetAttribute(name, value) {
        if (name.toLowerCase() === "lang") {
          nextLang = escapeHtmlAttribute(value);
        }
      },
      onAppend() {},
    });
    await handler(element);
    if (nextLang === null) {
      return html;
    }
    const replacement = nextLang;
    return html.replace(/<html\b([^>]*)>/i, (_fullMatch, rawAttributes: string) => {
      if (/\blang=(["'])[\s\S]*?\1/i.test(rawAttributes)) {
        return `<html${rawAttributes.replace(/\blang=(["'])[\s\S]*?\1/i, () => `lang="${replacement}"`)}>`;
      }
      return `<html${rawAttributes} lang="${replacement}">`;
    });
  }

  if (selector === "title") {
    let nextContent: string | null = null;
    const element = createRewriteElement("title", {
      onSetInnerContent(value, isHtml) {
        nextContent = isHtml ? value : escapeHtmlText(value);
      },
      onSetAttribute() {},
      onAppend() {},
    });
    await handler(element);
    if (nextContent === null) {
      return html;
    }
    const replacement = nextContent;
    return html.replace(/<title>[\s\S]*?<\/title>/i, () => `<title>${replacement}</title>`);
  }

  if (selector === 'meta[name="description"]') {
    let nextDescription: string | null = null;
    const element = createRewriteElement("meta", {
      onSetInnerContent() {},
      onSetAttribute(name, value) {
        if (name.toLowerCase() === "content") {
          nextDescription = escapeHtmlAttribute(value);
        }
      },
      onAppend() {},
    });
    await handler(element);
    if (nextDescription === null) {
      return html;
    }
    const replacement = nextDescription;
    return html.replace(/<meta\b[^>]*\bname=["']description["'][^>]*>/i, (tag) =>
      tag.replace(/\bcontent=(["'])[\s\S]*?\1/i, () => `content="${replacement}"`),
    );
  }

  if (selector === "head") {
    const appended: string[] = [];
    const element = createRewriteElement("head", {
      onSetInnerContent() {},
      onSetAttribute() {},
      onAppend(value, isHtml) {
        appended.push(isHtml ? value : escapeHtmlText(value));
      },
    });
    await handler(element);
    if (appended.length === 0) {
      return html;
    }
    const injection = appended.join("");
    return html.replace(/<\/head>/i, () => `${injection}</head>`);
  }

  return html;
}

export interface InstalledHtmlRewriterHandle {
  readonly isInstalled: boolean;
  getTransformCount(): number;
  restore(): void;
}

export function installTestHtmlRewriter(): InstalledHtmlRewriterHandle {
  let transformCount = 0;

  if (typeof HTMLRewriter === "function") {
    return {
      isInstalled: false,
      getTransformCount: () => transformCount,
      restore: () => {},
    };
  }

  class TestHtmlRewriter implements HTMLRewriter {
    private readonly elementHandlers: Array<{
      readonly selector: string;
      readonly handlers: HTMLRewriterElementContentHandlers;
    }> = [];

    on(selector: string, handlers: HTMLRewriterElementContentHandlers): HTMLRewriter {
      this.elementHandlers.push({ selector, handlers });
      return this;
    }

    onDocument(_handlers: HTMLRewriterDocumentContentHandlers): HTMLRewriter {
      return this;
    }

    transform(response: Response): Response {
      transformCount += 1;
      const registered = [...this.elementHandlers];
      const stream = new ReadableStream<Uint8Array>({
        async start(controller) {
          try {
            let html = await response.text();
            for (const entry of registered) {
              if (entry.handlers.element !== undefined) {
                html = await applySelectorRewrite(html, entry.selector, entry.handlers.element);
              }
            }
            controller.enqueue(new TextEncoder().encode(html));
            controller.close();
          } catch (error) {
            controller.error(error);
          }
        },
      });

      return new Response(stream, {
        status: response.status,
        statusText: response.statusText,
        headers: new Headers(response.headers),
      });
    }
  }

  Object.defineProperty(globalThis, "HTMLRewriter", {
    value: TestHtmlRewriter,
    configurable: true,
    writable: true,
  });

  let isActive = true;

  return {
    isInstalled: true,
    getTransformCount: () => transformCount,
    restore: () => {
      if (isActive) {
        Reflect.deleteProperty(globalThis, "HTMLRewriter");
        isActive = false;
      }
    },
  };
}
