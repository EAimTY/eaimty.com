/**
 * Unit tests for post-sanitization Markdown DOM enhancement invariants in
 * `src/web/markdown-enhance.ts`.
 *
 * # Coverage
 * - Fenced code block wrapping with language tokens (`language-rust`, multiple
 *   class tokens, missing language, non-matching tokens) and skipping bare
 *   `<pre>` elements without a direct `<code>` child.
 * - Accessible attributes on `.code-block-header`, `.code-block-copy` (with
 *   `aria-hidden="true"` brackets), and keyboard-scrollable `<pre>` groups.
 * - Idempotency across repeated calls for code blocks, tables, and task-list
 *   checkboxes without duplicating wrappers, headers, indicators, or click
 *   listeners.
 * - Copy interactions: exact `code.textContent` extraction across nested
 *   highlight.js spans, `"Copied"` / `"Failed"` label transitions, polite
 *   announcements, 2000ms reset timing, rapid re-click timer reset, and
 *   out-of-order async settlement protection.
 * - Disposal semantics: listener removal, active timer cancellation, and
 *   suppression of late-resolving or late-rejecting clipboard promises.
 * - Table `.table-scroll` wrapping with `role="group"` and `"Data table"`
 *   accessible label.
 * - Task-list checkbox enhancement for tight lists (`<li><input>`), loose lists
 *   (`<li><p><input>`), checked (`[x]`) vs unchecked (`[ ]`) indicators, nested
 *   task lists, and idempotency across repeated calls.
 * - `copyToClipboard` fallback behavior when `navigator.clipboard` is missing
 *   and receiver-preserving delegation when `navigator.clipboard.writeText` is
 *   available.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  copyToClipboard,
  type EnhanceableClassList,
  type EnhanceableContainer,
  type EnhanceableDocument,
  type EnhanceableElement,
  enhanceMarkdownContainer,
} from "./markdown-enhance.ts";

interface FakeElement extends EnhanceableElement<FakeElement>, EnhanceableContainer<FakeElement> {
  parentElement: FakeElement | null;
  readonly attributes: Map<string, string>;
  readonly childNodes: Array<FakeElement | string>;
  appendText(text: string): void;
  click(): void;
  getClickListenerCount(): number;
}

function createFakeDocument(): EnhanceableDocument<FakeElement> {
  const fakeDocument: EnhanceableDocument<FakeElement> = {
    createElement(tagName: string): FakeElement {
      const attributes = new Map<string, string>();
      const childNodes: Array<FakeElement | string> = [];
      const clickListeners = new Set<() => void>();

      const detachFromParent = (node: FakeElement): void => {
        const previousParent = node.parentElement;
        if (previousParent === null) {
          return;
        }
        const existingIndex = previousParent.childNodes.indexOf(node);
        if (existingIndex !== -1) {
          previousParent.childNodes.splice(existingIndex, 1);
        }
        node.parentElement = null;
      };

      const classList: EnhanceableClassList = {
        contains(token: string): boolean {
          if (token.length === 0) {
            return false;
          }
          const rawClass = attributes.get("class");
          if (rawClass === null || rawClass === undefined) {
            return false;
          }
          return rawClass.trim().split(/\s+/).includes(token);
        },
      };

      const matchesSelector = (candidate: FakeElement, selector: string): boolean => {
        if (selector.startsWith(".")) {
          return candidate.classList.contains(selector.slice(1));
        }
        return candidate.tagName.toLowerCase() === selector.toLowerCase();
      };

      const collectMatches = (
        root: FakeElement,
        selector: string,
        results: FakeElement[],
      ): void => {
        for (const child of root.childNodes) {
          if (typeof child === "string") {
            continue;
          }
          if (matchesSelector(child, selector)) {
            results.push(child);
          }
          collectMatches(child, selector, results);
        }
      };

      const element: FakeElement = {
        tagName: tagName.toUpperCase(),
        ownerDocument: fakeDocument,
        parentElement: null,
        attributes,
        childNodes,
        classList,
        get children(): readonly FakeElement[] {
          return childNodes.filter((node): node is FakeElement => typeof node !== "string");
        },
        get textContent(): string {
          return childNodes
            .map((node) => (typeof node === "string" ? node : (node.textContent ?? "")))
            .join("");
        },
        set textContent(value: string | null) {
          for (const node of childNodes) {
            if (typeof node !== "string") {
              node.parentElement = null;
            }
          }
          childNodes.length = 0;
          if (value !== null && value.length > 0) {
            childNodes.push(value);
          }
        },
        getAttribute(qualifiedName: string): string | null {
          return attributes.get(qualifiedName) ?? null;
        },
        setAttribute(qualifiedName: string, value: string): void {
          attributes.set(qualifiedName, value);
        },
        querySelectorAll(selectors: string): readonly FakeElement[] {
          const matches: FakeElement[] = [];
          collectMatches(element, selectors, matches);
          return matches;
        },
        insertBefore(node: FakeElement, child: FakeElement | null): FakeElement {
          detachFromParent(node);
          if (child === null) {
            childNodes.push(node);
          } else {
            const targetIndex = childNodes.indexOf(child);
            if (targetIndex === -1) {
              throw new Error("Reference child was not found in parent.");
            }
            childNodes.splice(targetIndex, 0, node);
          }
          node.parentElement = element;
          return node;
        },
        appendChild(node: FakeElement): FakeElement {
          detachFromParent(node);
          childNodes.push(node);
          node.parentElement = element;
          return node;
        },
        appendText(text: string): void {
          childNodes.push(text);
        },
        addEventListener(_type: "click", listener: () => void): void {
          clickListeners.add(listener);
        },
        removeEventListener(_type: "click", listener: () => void): void {
          clickListeners.delete(listener);
        },
        click(): void {
          for (const listener of [...clickListeners]) {
            listener();
          }
        },
        getClickListenerCount(): number {
          return clickListeners.size;
        },
      };

      return element;
    },
  };

  return fakeDocument;
}

interface DeferredPromise {
  readonly promise: Promise<void>;
  readonly resolve: () => void;
  readonly reject: (reason?: unknown) => void;
}

function createDeferred(): DeferredPromise {
  let resolvePromise: (() => void) | undefined;
  let rejectPromise: ((reason?: unknown) => void) | undefined;
  const promise = new Promise<void>((resolve, reject) => {
    resolvePromise = resolve;
    rejectPromise = reject;
  });
  if (resolvePromise === undefined || rejectPromise === undefined) {
    throw new Error("Promise executor did not initialize deferred handlers.");
  }
  return {
    promise,
    resolve: resolvePromise,
    reject: rejectPromise,
  };
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
}

const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");

function stubNavigator(value: unknown): void {
  Object.defineProperty(globalThis, "navigator", {
    value,
    configurable: true,
    writable: true,
  });
}

afterEach(() => {
  vi.useRealTimers();
  if (originalNavigatorDescriptor === undefined) {
    Reflect.deleteProperty(globalThis, "navigator");
  } else {
    Object.defineProperty(globalThis, "navigator", originalNavigatorDescriptor);
  }
});

describe("enhanceMarkdownContainer code blocks", () => {
  it("wraps a language-tagged code block with retro header, accessible button, and focusable pre", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const beforeParagraph = fakeDocument.createElement("p");
    beforeParagraph.textContent = "Intro";
    const afterParagraph = fakeDocument.createElement("p");
    afterParagraph.textContent = "Outro";

    const pre = fakeDocument.createElement("pre");
    const code = fakeDocument.createElement("code");
    code.setAttribute("class", "hljs language-rust");
    const keywordSpan = fakeDocument.createElement("span");
    keywordSpan.setAttribute("class", "hljs-keyword");
    keywordSpan.textContent = "fn";
    code.appendChild(keywordSpan);
    code.appendText(" main() {}");
    pre.appendChild(code);

    container.appendChild(beforeParagraph);
    container.appendChild(pre);
    container.appendChild(afterParagraph);

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    expect(container.children).toHaveLength(3);
    expect(container.children[0]).toBe(beforeParagraph);
    expect(container.children[2]).toBe(afterParagraph);

    const wrapper = container.children[1];
    expect(wrapper?.tagName).toBe("DIV");
    expect(wrapper?.getAttribute("class")).toBe("code-block");
    expect(wrapper?.children).toHaveLength(2);

    const header = wrapper?.children[0];
    expect(header?.tagName).toBe("DIV");
    expect(header?.getAttribute("class")).toBe("code-block-header");
    expect(header?.getAttribute("lang")).toBe("en");
    expect(header?.children).toHaveLength(2);

    const languageSpan = header?.children[0];
    expect(languageSpan?.tagName).toBe("SPAN");
    expect(languageSpan?.getAttribute("class")).toBe("code-block-lang");
    expect(languageSpan?.textContent).toBe("rust");

    const copyButton = header?.children[1];
    expect(copyButton?.tagName).toBe("BUTTON");
    expect(copyButton?.getAttribute("class")).toBe("code-block-copy");
    expect(copyButton?.getAttribute("type")).toBe("button");
    expect(copyButton?.getAttribute("aria-label")).toBe("Copy rust code");
    expect(copyButton?.children).toHaveLength(3);
    expect(copyButton?.children[0]?.getAttribute("aria-hidden")).toBe("true");
    expect(copyButton?.children[0]?.textContent).toBe("[");
    expect(copyButton?.children[1]?.getAttribute("aria-hidden")).toBeNull();
    expect(copyButton?.children[1]?.textContent).toBe("Copy");
    expect(copyButton?.children[2]?.getAttribute("aria-hidden")).toBe("true");
    expect(copyButton?.children[2]?.textContent).toBe("]");

    expect(wrapper?.children[1]).toBe(pre);
    expect(pre.getAttribute("tabindex")).toBe("0");
    expect(pre.getAttribute("role")).toBe("group");
    expect(pre.getAttribute("aria-label")).toBe("rust code block");

    cleanup();
  });

  it("wraps code blocks without a valid language token cleanly and skips bare pre elements", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");

    const plainPre = fakeDocument.createElement("pre");
    const plainCode = fakeDocument.createElement("code");
    plainCode.setAttribute("class", "hljs language-Rust language-");
    plainCode.textContent = "echo hello";
    plainPre.appendChild(plainCode);

    const barePre = fakeDocument.createElement("pre");
    barePre.textContent = "raw preformatted text";

    const multiLanguagePre = fakeDocument.createElement("pre");
    const multiLanguageCode = fakeDocument.createElement("code");
    multiLanguageCode.setAttribute("class", "hljs language-ts-2 language-js");
    multiLanguageCode.textContent = "const value = 1;";
    multiLanguagePre.appendChild(multiLanguageCode);

    container.appendChild(plainPre);
    container.appendChild(barePre);
    container.appendChild(multiLanguagePre);

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    const plainWrapper = container.children[0];
    expect(plainWrapper?.getAttribute("class")).toBe("code-block");
    const plainHeader = plainWrapper?.children[0];
    expect(plainHeader?.children).toHaveLength(1);
    const plainButton = plainHeader?.children[0];
    expect(plainButton?.getAttribute("aria-label")).toBe("Copy code");
    expect(plainPre.getAttribute("tabindex")).toBe("0");
    expect(plainPre.getAttribute("role")).toBe("group");
    expect(plainPre.getAttribute("aria-label")).toBe("Code block");

    expect(container.children[1]).toBe(barePre);
    expect(barePre.parentElement).toBe(container);
    expect(barePre.getAttribute("tabindex")).toBeNull();

    const multiLanguageWrapper = container.children[2];
    const multiLanguageHeader = multiLanguageWrapper?.children[0];
    expect(multiLanguageHeader?.children[0]?.textContent).toBe("ts-2");
    expect(multiLanguagePre.getAttribute("aria-label")).toBe("ts-2 code block");

    cleanup();
  });

  it("is idempotent across repeated calls for both code blocks and tables", async () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");

    const pre = fakeDocument.createElement("pre");
    const code = fakeDocument.createElement("code");
    code.setAttribute("class", "hljs language-bash");
    code.textContent = "ls -la";
    pre.appendChild(code);

    const table = fakeDocument.createElement("table");
    container.appendChild(pre);
    container.appendChild(table);

    const copyCalls: string[] = [];
    const copyText = async (text: string): Promise<void> => {
      copyCalls.push(text);
    };

    const cleanupFirst = enhanceMarkdownContainer(container, {
      copyText,
      onAnnounce: () => {},
    });
    const cleanupSecond = enhanceMarkdownContainer(container, {
      copyText,
      onAnnounce: () => {},
    });

    expect(container.querySelectorAll(".code-block")).toHaveLength(1);
    expect(container.querySelectorAll(".code-block-header")).toHaveLength(1);
    expect(container.querySelectorAll(".table-scroll")).toHaveLength(1);

    const copyButton = container.querySelectorAll(".code-block-copy")[0];
    expect(copyButton?.getClickListenerCount()).toBe(1);

    copyButton?.click();
    await flushMicrotasks();
    expect(copyCalls).toEqual(["ls -la"]);

    cleanupSecond();
    cleanupFirst();
  });
});

describe("enhanceMarkdownContainer copy interaction and disposal", () => {
  it("copies full code text, announces success, resets after 2000ms, and extends timeout on rapid re-click", async () => {
    vi.useFakeTimers();

    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");

    const rustPre = fakeDocument.createElement("pre");
    const rustCode = fakeDocument.createElement("code");
    rustCode.setAttribute("class", "hljs language-rust");
    const keywordSpan = fakeDocument.createElement("span");
    keywordSpan.setAttribute("class", "hljs-keyword");
    keywordSpan.textContent = "let";
    rustCode.appendChild(keywordSpan);
    rustCode.appendText(" answer = 42;\n");
    rustPre.appendChild(rustCode);

    const plainPre = fakeDocument.createElement("pre");
    const plainCode = fakeDocument.createElement("code");
    plainCode.textContent = "plain text";
    plainPre.appendChild(plainCode);

    container.appendChild(rustPre);
    container.appendChild(plainPre);

    const copiedTexts: string[] = [];
    const announcements: string[] = [];

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async (text) => {
        copiedTexts.push(text);
      },
      onAnnounce: (message) => {
        announcements.push(message);
      },
    });

    const buttons = container.querySelectorAll(".code-block-copy");
    const rustButton = buttons[0];
    const rustLabel = rustButton?.children[1];
    const plainButton = buttons[1];
    const plainLabel = plainButton?.children[1];

    rustButton?.click();
    await flushMicrotasks();

    expect(copiedTexts).toEqual(["let answer = 42;\n"]);
    expect(rustLabel?.textContent).toBe("Copied");
    expect(announcements).toEqual(["Copied rust code to clipboard."]);

    vi.advanceTimersByTime(1500);
    expect(rustLabel?.textContent).toBe("Copied");

    // Rapid second click resets the 2000ms timer rather than letting the first timer revert early.
    rustButton?.click();
    await flushMicrotasks();
    expect(copiedTexts).toEqual(["let answer = 42;\n", "let answer = 42;\n"]);
    expect(announcements).toEqual([
      "Copied rust code to clipboard.",
      "Copied rust code to clipboard.",
    ]);

    vi.advanceTimersByTime(1999);
    expect(rustLabel?.textContent).toBe("Copied");

    vi.advanceTimersByTime(1);
    expect(rustLabel?.textContent).toBe("Copy");

    // Code block without a language announces the generic message.
    plainButton?.click();
    await flushMicrotasks();
    expect(plainLabel?.textContent).toBe("Copied");
    expect(announcements[2]).toBe("Copied code to clipboard.");

    vi.advanceTimersByTime(2000);
    expect(plainLabel?.textContent).toBe("Copy");

    cleanup();
  });

  it("handles rejected copy promises cleanly with Failed label, announcement, and 2000ms reset", async () => {
    vi.useFakeTimers();

    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const pre = fakeDocument.createElement("pre");
    const code = fakeDocument.createElement("code");
    code.setAttribute("class", "hljs language-python");
    code.textContent = "print(1)";
    pre.appendChild(code);
    container.appendChild(pre);

    const announcements: string[] = [];
    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {
        throw new Error("Permission denied");
      },
      onAnnounce: (message) => {
        announcements.push(message);
      },
    });

    const copyButton = container.querySelectorAll(".code-block-copy")[0];
    const copyLabel = copyButton?.children[1];

    copyButton?.click();
    await flushMicrotasks();

    expect(copyLabel?.textContent).toBe("Failed");
    expect(announcements).toEqual(["Failed to copy code to clipboard."]);

    vi.advanceTimersByTime(2000);
    expect(copyLabel?.textContent).toBe("Copy");

    cleanup();
  });

  it("ignores stale out-of-order clipboard settlements after a newer click completes", async () => {
    vi.useFakeTimers();

    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const pre = fakeDocument.createElement("pre");
    const code = fakeDocument.createElement("code");
    code.setAttribute("class", "hljs language-go");
    code.textContent = "package main";
    pre.appendChild(code);
    container.appendChild(pre);

    const firstAttempt = createDeferred();
    const secondAttempt = createDeferred();
    let callIndex = 0;
    const announcements: string[] = [];

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: () => {
        callIndex += 1;
        return callIndex === 1 ? firstAttempt.promise : secondAttempt.promise;
      },
      onAnnounce: (message) => {
        announcements.push(message);
      },
    });

    const copyButton = container.querySelectorAll(".code-block-copy")[0];
    const copyLabel = copyButton?.children[1];

    copyButton?.click();
    copyButton?.click();

    secondAttempt.resolve();
    await flushMicrotasks();
    expect(copyLabel?.textContent).toBe("Copied");
    expect(announcements).toEqual(["Copied go code to clipboard."]);

    firstAttempt.reject(new Error("late failure"));
    await flushMicrotasks();
    expect(copyLabel?.textContent).toBe("Copied");
    expect(announcements).toEqual(["Copied go code to clipboard."]);

    cleanup();
  });

  it("removes listeners, cancels pending reset timers, and suppresses late async settlements on cleanup", async () => {
    vi.useFakeTimers();

    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");

    const preOne = fakeDocument.createElement("pre");
    const codeOne = fakeDocument.createElement("code");
    codeOne.setAttribute("class", "hljs language-sql");
    codeOne.textContent = "SELECT 1;";
    preOne.appendChild(codeOne);

    const preTwo = fakeDocument.createElement("pre");
    const codeTwo = fakeDocument.createElement("code");
    codeTwo.setAttribute("class", "hljs language-json");
    codeTwo.textContent = "{}";
    preTwo.appendChild(codeTwo);

    container.appendChild(preOne);
    container.appendChild(preTwo);

    const deferredResolve = createDeferred();
    const deferredReject = createDeferred();
    const copyCalls: string[] = [];
    const announcements: string[] = [];

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: (text) => {
        copyCalls.push(text);
        if (copyCalls.length === 1) {
          return Promise.resolve();
        }
        if (copyCalls.length === 2) {
          return deferredResolve.promise;
        }
        return deferredReject.promise;
      },
      onAnnounce: (message) => {
        announcements.push(message);
      },
    });

    const buttons = container.querySelectorAll(".code-block-copy");
    const buttonOne = buttons[0];
    const labelOne = buttonOne?.children[1];
    const buttonTwo = buttons[1];
    const labelTwo = buttonTwo?.children[1];

    // Block 1 succeeds and schedules a 2000ms reset timer.
    buttonOne?.click();
    await flushMicrotasks();
    expect(labelOne?.textContent).toBe("Copied");
    expect(announcements).toEqual(["Copied sql code to clipboard."]);

    // Block 1 starts a second copy that will resolve after cleanup; Block 2 starts one that will reject after cleanup.
    buttonOne?.click();
    buttonTwo?.click();

    cleanup();
    // Cleanup is idempotent.
    cleanup();

    expect(buttonOne?.getClickListenerCount()).toBe(0);
    expect(buttonTwo?.getClickListenerCount()).toBe(0);

    // Subsequent clicks must not trigger copyText.
    buttonOne?.click();
    expect(copyCalls).toHaveLength(3);

    // Pending reset timer from Block 1 was cleared, so advancing time must not mutate detached nodes.
    vi.advanceTimersByTime(5000);
    expect(labelOne?.textContent).toBe("Copied");

    // Late settlements must neither mutate DOM nor emit announcements.
    deferredResolve.resolve();
    deferredReject.reject(new Error("late error"));
    await flushMicrotasks();

    expect(labelOne?.textContent).toBe("Copied");
    expect(labelTwo?.textContent).toBe("Copy");
    expect(announcements).toEqual(["Copied sql code to clipboard."]);
  });
});

describe("enhanceMarkdownContainer tables", () => {
  it("wraps tables in keyboard-scrollable .table-scroll groups labeled Data table", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");

    const firstTable = fakeDocument.createElement("table");
    const secondTable = fakeDocument.createElement("table");

    container.appendChild(firstTable);
    container.appendChild(secondTable);

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    expect(container.children).toHaveLength(2);

    const firstWrapper = container.children[0];
    expect(firstWrapper?.tagName).toBe("DIV");
    expect(firstWrapper?.getAttribute("class")).toBe("table-scroll");
    expect(firstWrapper?.getAttribute("tabindex")).toBe("0");
    expect(firstWrapper?.getAttribute("role")).toBe("group");
    expect(firstWrapper?.getAttribute("aria-label")).toBe("Data table");
    expect(firstWrapper?.children[0]).toBe(firstTable);

    const secondWrapper = container.children[1];
    expect(secondWrapper?.getAttribute("class")).toBe("table-scroll");
    expect(secondWrapper?.getAttribute("tabindex")).toBe("0");
    expect(secondWrapper?.getAttribute("role")).toBe("group");
    expect(secondWrapper?.getAttribute("aria-label")).toBe("Data table");
    expect(secondWrapper?.children[0]).toBe(secondTable);

    cleanup();
  });
});

describe("enhanceMarkdownContainer task-list checkboxes", () => {
  it("enhances tight task-list checkboxes with sr-only native inputs, aria-hidden indicators, and task-list-item classes", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const list = fakeDocument.createElement("ul");

    const uncheckedItem = fakeDocument.createElement("li");
    const uncheckedInput = fakeDocument.createElement("input");
    uncheckedInput.setAttribute("type", "checkbox");
    uncheckedInput.setAttribute("disabled", "");
    uncheckedItem.appendChild(uncheckedInput);
    uncheckedItem.appendText(" Write tests");

    const checkedItem = fakeDocument.createElement("li");
    checkedItem.setAttribute("class", "existing-item");
    const checkedInput = fakeDocument.createElement("input");
    checkedInput.setAttribute("type", "checkbox");
    checkedInput.setAttribute("disabled", "");
    checkedInput.setAttribute("checked", "");
    checkedItem.appendChild(checkedInput);
    checkedItem.appendText(" Ship fix");

    const regularItem = fakeDocument.createElement("li");
    regularItem.textContent = "Plain bullet";

    list.appendChild(uncheckedItem);
    list.appendChild(checkedItem);
    list.appendChild(regularItem);
    container.appendChild(list);

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    expect(uncheckedItem.getAttribute("class")).toBe("task-list-item");
    expect(uncheckedInput.getAttribute("class")).toBe("sr-only");
    expect(uncheckedInput.getAttribute("disabled")).toBe("");
    expect(uncheckedInput.getAttribute("checked")).toBeNull();
    expect(uncheckedItem.children).toHaveLength(2);
    expect(uncheckedItem.children[0]?.tagName).toBe("SPAN");
    expect(uncheckedItem.children[0]?.getAttribute("aria-hidden")).toBe("true");
    expect(uncheckedItem.children[0]?.getAttribute("class")).toBe("task-checkbox");
    expect(uncheckedItem.children[0]?.textContent).toBe("[ ]");
    expect(uncheckedItem.children[1]).toBe(uncheckedInput);

    expect(checkedItem.getAttribute("class")).toBe("existing-item task-list-item");
    expect(checkedInput.getAttribute("class")).toBe("sr-only");
    expect(checkedInput.getAttribute("checked")).toBe("");
    expect(checkedItem.children).toHaveLength(2);
    expect(checkedItem.children[0]?.tagName).toBe("SPAN");
    expect(checkedItem.children[0]?.getAttribute("aria-hidden")).toBe("true");
    expect(checkedItem.children[0]?.getAttribute("class")).toBe(
      "task-checkbox task-checkbox-checked",
    );
    expect(checkedItem.children[0]?.textContent).toBe("[x]");
    expect(checkedItem.children[1]).toBe(checkedInput);

    expect(regularItem.getAttribute("class")).toBeNull();

    cleanup();
  });

  it("enhances loose task-list checkboxes inside <li><p><input></p></li> and marks the enclosing <li>", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const list = fakeDocument.createElement("ul");

    const looseItem = fakeDocument.createElement("li");
    const paragraph = fakeDocument.createElement("p");
    const checkedInput = fakeDocument.createElement("input");
    checkedInput.setAttribute("type", "checkbox");
    checkedInput.setAttribute("disabled", "");
    checkedInput.setAttribute("checked", "");
    paragraph.appendChild(checkedInput);
    paragraph.appendText(" Loose completed task");
    looseItem.appendChild(paragraph);
    list.appendChild(looseItem);
    container.appendChild(list);

    const cleanup = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    expect(looseItem.getAttribute("class")).toBe("task-list-item");
    expect(paragraph.getAttribute("class")).toBeNull();
    expect(checkedInput.getAttribute("class")).toBe("sr-only");
    expect(paragraph.children).toHaveLength(2);
    expect(paragraph.children[0]?.tagName).toBe("SPAN");
    expect(paragraph.children[0]?.getAttribute("aria-hidden")).toBe("true");
    expect(paragraph.children[0]?.getAttribute("class")).toBe(
      "task-checkbox task-checkbox-checked",
    );
    expect(paragraph.children[0]?.textContent).toBe("[x]");
    expect(paragraph.children[1]).toBe(checkedInput);

    cleanup();
  });

  it("enhances nested task lists and remains idempotent across repeated calls", () => {
    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const outerList = fakeDocument.createElement("ul");

    const outerItem = fakeDocument.createElement("li");
    const outerInput = fakeDocument.createElement("input");
    outerInput.setAttribute("type", "checkbox");
    outerInput.setAttribute("disabled", "");
    outerItem.appendChild(outerInput);
    outerItem.appendText(" Parent task");

    const innerList = fakeDocument.createElement("ul");
    const innerItem = fakeDocument.createElement("li");
    const innerParagraph = fakeDocument.createElement("p");
    const innerInput = fakeDocument.createElement("input");
    innerInput.setAttribute("type", "checkbox");
    innerInput.setAttribute("disabled", "");
    innerInput.setAttribute("checked", "");
    innerParagraph.appendChild(innerInput);
    innerParagraph.appendText(" Nested loose task");
    innerItem.appendChild(innerParagraph);
    innerList.appendChild(innerItem);

    outerItem.appendChild(innerList);
    outerList.appendChild(outerItem);
    container.appendChild(outerList);

    const cleanupFirst = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });
    const cleanupSecond = enhanceMarkdownContainer(container, {
      copyText: async () => {},
      onAnnounce: () => {},
    });

    expect(outerItem.getAttribute("class")).toBe("task-list-item");
    expect(innerItem.getAttribute("class")).toBe("task-list-item");
    expect(outerInput.getAttribute("class")).toBe("sr-only");
    expect(innerInput.getAttribute("class")).toBe("sr-only");

    const indicators = container.querySelectorAll(".task-checkbox");
    expect(indicators).toHaveLength(2);
    expect(indicators[0]?.textContent).toBe("[ ]");
    expect(indicators[0]?.getAttribute("class")).toBe("task-checkbox");
    expect(indicators[1]?.textContent).toBe("[x]");
    expect(indicators[1]?.getAttribute("class")).toBe("task-checkbox task-checkbox-checked");

    cleanupSecond();
    cleanupFirst();
  });
});

describe("copyToClipboard", () => {
  it("rejects cleanly when navigator.clipboard is unavailable and triggers Failed state when passed as copyText", async () => {
    vi.useFakeTimers();
    stubNavigator({});

    await expect(copyToClipboard("hello")).rejects.toThrow("Clipboard API is unavailable.");

    const fakeDocument = createFakeDocument();
    const container = fakeDocument.createElement("div");
    const pre = fakeDocument.createElement("pre");
    const code = fakeDocument.createElement("code");
    code.textContent = "hello";
    pre.appendChild(code);
    container.appendChild(pre);

    const announcements: string[] = [];
    const cleanup = enhanceMarkdownContainer(container, {
      copyText: copyToClipboard,
      onAnnounce: (message) => {
        announcements.push(message);
      },
    });

    const copyButton = container.querySelectorAll(".code-block-copy")[0];
    const copyLabel = copyButton?.children[1];

    copyButton?.click();
    await flushMicrotasks();

    expect(copyLabel?.textContent).toBe("Failed");
    expect(announcements).toEqual(["Failed to copy code to clipboard."]);

    cleanup();
  });

  it("delegates to navigator.clipboard.writeText while preserving clipboard receiver binding", async () => {
    const written: string[] = [];
    const fakeClipboard = {
      async writeText(this: unknown, text: string): Promise<void> {
        if (this !== fakeClipboard) {
          throw new TypeError("Illegal invocation");
        }
        written.push(text);
      },
    };
    stubNavigator({ clipboard: fakeClipboard });

    await copyToClipboard("fn main() {}");
    expect(written).toEqual(["fn main() {}"]);
  });
});
