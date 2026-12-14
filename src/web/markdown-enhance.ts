/**
 * Post-sanitization DOM enhancement helper for rendered Markdown containers.
 *
 * # Enhancement Contract
 * - Operates strictly AFTER DOMPurify-sanitized HTML has been inserted into a
 *   `.markdown-body` container, keeping `src/web/markdown.ts` sanitization
 *   allowlists unchanged.
 * - Code blocks (`<pre>` with a direct `<code>` child):
 *   - Idempotently wraps `<pre>` in `<div class="code-block">` with a retro
 *     header `<div class="code-block-header" lang="en">` containing an optional
 *     `<span class="code-block-lang">{language}</span>` (extracted from the
 *     first `language-[a-z0-9-]+` class token on `<code>`) and an accessible
 *     `<button class="code-block-copy" type="button">` with decorative brackets
 *     hidden from assistive technology.
 *   - Marks `<pre>` keyboard-scrollable (`tabindex="0"`, `role="group"`, and
 *     language-aware `aria-label`).
 *   - Copies `code.textContent ?? ""` via the required `copyText` callback
 *     (such as `copyToClipboard`), updates visible button state to
 *     `"Copied"` or `"Failed"` for 2000ms, and emits polite live-region messages
 *     through `onAnnounce`. Out-of-order async clicks are guarded by per-block
 *     sequence counters so stale completions never clobber newer outcomes.
 * - Tables (`<table>`):
 *   - Idempotently wraps `<table>` in `<div class="table-scroll" tabindex="0"
 *     role="group" aria-label="Data table">`.
 * - Task-list checkboxes (`<input type="checkbox">`):
 *   - Idempotently keeps native disabled `<input type="checkbox">` elements in
 *     the DOM with class `sr-only` so assistive technologies preserve native
 *     checkbox semantics and checked/unchecked state.
 *   - Inserts an adjacent `<span aria-hidden="true" class="task-checkbox">[ ]</span>`
 *     (or `class="task-checkbox task-checkbox-checked"` with `"[x]"` when the
 *     `checked` attribute is present) so visual indicators render consistently
 *     across engines including Firefox/Gecko.
 *   - Adds class `task-list-item` to the enclosing `<li>` (direct parent `<li>`
 *     for tight lists or grandparent `<li>` via `<p>` for loose lists).
 *
 * # Lifecycle & Cleanup Invariants
 * - Returns an idempotent `() => void` cleanup function that removes all
 *   registered click listeners, clears all pending label-reset timers, and
 *   marks the enhancement instance disposed so late-settling clipboard promises
 *   never mutate detached nodes or fire announcements after unmount/re-render.
 */

export interface EnhanceableClassList {
  contains(token: string): boolean;
}

export interface EnhanceableDocument<E extends EnhanceableElement<E>> {
  createElement(tagName: string): E;
}

export interface EnhanceableElement<E extends EnhanceableElement<E>> {
  readonly tagName: string;
  readonly parentElement: E | null;
  readonly children: ArrayLike<E>;
  readonly classList: EnhanceableClassList;
  textContent: string | null;
  getAttribute(qualifiedName: string): string | null;
  setAttribute(qualifiedName: string, value: string): void;
  insertBefore(node: E, child: E | null): unknown;
  appendChild(node: E): unknown;
  addEventListener(type: "click", listener: () => void): void;
  removeEventListener(type: "click", listener: () => void): void;
}

export interface EnhanceableContainer<E extends EnhanceableElement<E>> {
  readonly ownerDocument: EnhanceableDocument<E>;
  querySelectorAll(selectors: string): ArrayLike<E>;
}

export interface EnhanceMarkdownOptions {
  readonly copyText: (text: string) => Promise<void>;
  readonly onAnnounce: (message: string) => void;
}

interface RegisteredClickListener<E extends EnhanceableElement<E>> {
  readonly target: E;
  readonly listener: () => void;
}

const LANGUAGE_CLASS_PATTERN = /^language-([a-z0-9-]+)$/;
const CODE_BLOCK_WRAPPER_CLASS = "code-block";
const CODE_BLOCK_HEADER_CLASS = "code-block-header";
const CODE_BLOCK_LANGUAGE_CLASS = "code-block-lang";
const CODE_BLOCK_COPY_CLASS = "code-block-copy";
const TABLE_SCROLL_WRAPPER_CLASS = "table-scroll";
const DEFAULT_TABLE_LABEL = "Data table";
const SR_ONLY_CLASS = "sr-only";
const TASK_LIST_ITEM_CLASS = "task-list-item";
const TASK_CHECKBOX_CLASS = "task-checkbox";
const TASK_CHECKBOX_CHECKED_CLASS = "task-checkbox-checked";
const TASK_CHECKBOX_UNCHECKED_TEXT = "[ ]";
const TASK_CHECKBOX_CHECKED_TEXT = "[x]";
const COPY_LABEL_DEFAULT = "Copy";
const COPY_LABEL_COPIED = "Copied";
const COPY_LABEL_FAILED = "Failed";
const COPY_RESET_DELAY_MS = 2000;

export async function copyToClipboard(text: string): Promise<void> {
  const clipboard: Clipboard | undefined =
    typeof navigator !== "undefined" ? navigator.clipboard : undefined;
  if (clipboard === undefined || typeof clipboard.writeText !== "function") {
    throw new Error("Clipboard API is unavailable.");
  }
  await clipboard.writeText(text);
}

function findDirectChildByTag<E extends EnhanceableElement<E>>(
  parent: E,
  expectedTagName: string,
): E | null {
  for (let index = 0; index < parent.children.length; index += 1) {
    const child = parent.children[index];
    if (child !== undefined && child.tagName.toLowerCase() === expectedTagName) {
      return child;
    }
  }
  return null;
}

function extractCodeLanguage<E extends EnhanceableElement<E>>(codeElement: E): string | null {
  const rawClass = codeElement.getAttribute("class");
  if (rawClass === null) {
    return null;
  }

  for (const token of rawClass.trim().split(/\s+/)) {
    const match = LANGUAGE_CLASS_PATTERN.exec(token);
    if (match?.[1] !== undefined) {
      return match[1];
    }
  }

  return null;
}

function addClassToken<E extends EnhanceableElement<E>>(element: E, token: string): void {
  if (element.classList.contains(token)) {
    return;
  }
  const existingClass = element.getAttribute("class")?.trim() ?? "";
  element.setAttribute("class", existingClass.length > 0 ? `${existingClass} ${token}` : token);
}

function findEnclosingTaskListItem<E extends EnhanceableElement<E>>(parentElement: E): E | null {
  const parentTag = parentElement.tagName.toLowerCase();
  if (parentTag === "li") {
    return parentElement;
  }
  if (
    parentTag === "p" &&
    parentElement.parentElement !== null &&
    parentElement.parentElement.tagName.toLowerCase() === "li"
  ) {
    return parentElement.parentElement;
  }
  return null;
}

function enhanceTaskCheckbox<E extends EnhanceableElement<E>>(
  inputElement: E,
  ownerDocument: EnhanceableDocument<E>,
): void {
  if (inputElement.getAttribute("type")?.trim().toLowerCase() !== "checkbox") {
    return;
  }
  const parentElement = inputElement.parentElement;
  if (parentElement === null || inputElement.classList.contains(SR_ONLY_CLASS)) {
    return;
  }

  const isChecked = inputElement.getAttribute("checked") !== null;
  addClassToken(inputElement, SR_ONLY_CLASS);

  const indicator = ownerDocument.createElement("span");
  indicator.setAttribute("aria-hidden", "true");
  indicator.setAttribute(
    "class",
    isChecked ? `${TASK_CHECKBOX_CLASS} ${TASK_CHECKBOX_CHECKED_CLASS}` : TASK_CHECKBOX_CLASS,
  );
  indicator.textContent = isChecked ? TASK_CHECKBOX_CHECKED_TEXT : TASK_CHECKBOX_UNCHECKED_TEXT;
  parentElement.insertBefore(indicator, inputElement);

  const listItem = findEnclosingTaskListItem(parentElement);
  if (listItem !== null) {
    addClassToken(listItem, TASK_LIST_ITEM_CLASS);
  }
}

function enhanceTable<E extends EnhanceableElement<E>>(
  tableElement: E,
  ownerDocument: EnhanceableDocument<E>,
): void {
  const parentElement = tableElement.parentElement;
  if (parentElement === null || parentElement.classList.contains(TABLE_SCROLL_WRAPPER_CLASS)) {
    return;
  }

  const wrapper = ownerDocument.createElement("div");
  wrapper.setAttribute("class", TABLE_SCROLL_WRAPPER_CLASS);
  wrapper.setAttribute("tabindex", "0");
  wrapper.setAttribute("role", "group");
  wrapper.setAttribute("aria-label", DEFAULT_TABLE_LABEL);

  parentElement.insertBefore(wrapper, tableElement);
  wrapper.appendChild(tableElement);
}

export function enhanceMarkdownContainer<E extends EnhanceableElement<E>>(
  container: EnhanceableContainer<E>,
  options: EnhanceMarkdownOptions,
): () => void {
  const ownerDocument = container.ownerDocument;
  const { copyText } = options;
  const registeredListeners: RegisteredClickListener<E>[] = [];
  const activeTimers = new Set<ReturnType<typeof setTimeout>>();
  let isDisposed = false;

  const preElements = Array.from(container.querySelectorAll("pre"));
  for (const preElement of preElements) {
    const parentElement = preElement.parentElement;
    if (parentElement === null || parentElement.classList.contains(CODE_BLOCK_WRAPPER_CLASS)) {
      continue;
    }

    const codeElement = findDirectChildByTag(preElement, "code");
    if (codeElement === null) {
      continue;
    }

    const language = extractCodeLanguage(codeElement);

    const wrapper = ownerDocument.createElement("div");
    wrapper.setAttribute("class", CODE_BLOCK_WRAPPER_CLASS);

    const header = ownerDocument.createElement("div");
    header.setAttribute("class", CODE_BLOCK_HEADER_CLASS);
    header.setAttribute("lang", "en");

    if (language !== null) {
      const languageElement = ownerDocument.createElement("span");
      languageElement.setAttribute("class", CODE_BLOCK_LANGUAGE_CLASS);
      languageElement.textContent = language;
      header.appendChild(languageElement);
    }

    const copyButton = ownerDocument.createElement("button");
    copyButton.setAttribute("class", CODE_BLOCK_COPY_CLASS);
    copyButton.setAttribute("type", "button");
    copyButton.setAttribute(
      "aria-label",
      language !== null ? `Copy ${language} code` : "Copy code",
    );

    const leftBracket = ownerDocument.createElement("span");
    leftBracket.setAttribute("aria-hidden", "true");
    leftBracket.textContent = "[";

    const copyLabelElement = ownerDocument.createElement("span");
    copyLabelElement.textContent = COPY_LABEL_DEFAULT;

    const rightBracket = ownerDocument.createElement("span");
    rightBracket.setAttribute("aria-hidden", "true");
    rightBracket.textContent = "]";

    copyButton.appendChild(leftBracket);
    copyButton.appendChild(copyLabelElement);
    copyButton.appendChild(rightBracket);
    header.appendChild(copyButton);

    preElement.setAttribute("tabindex", "0");
    preElement.setAttribute("role", "group");
    preElement.setAttribute(
      "aria-label",
      language !== null ? `${language} code block` : "Code block",
    );

    parentElement.insertBefore(wrapper, preElement);
    wrapper.appendChild(header);
    wrapper.appendChild(preElement);

    let resetTimer: ReturnType<typeof setTimeout> | null = null;
    let latestCopySequence = 0;

    const scheduleLabelReset = (): void => {
      if (resetTimer !== null) {
        clearTimeout(resetTimer);
        activeTimers.delete(resetTimer);
      }
      const timerId = setTimeout(() => {
        activeTimers.delete(timerId);
        if (resetTimer === timerId) {
          resetTimer = null;
        }
        if (!isDisposed) {
          copyLabelElement.textContent = COPY_LABEL_DEFAULT;
        }
      }, COPY_RESET_DELAY_MS);
      resetTimer = timerId;
      activeTimers.add(timerId);
    };

    const handleCopyClick = (): void => {
      if (isDisposed) {
        return;
      }
      const copySequence = ++latestCopySequence;
      const codeText = codeElement.textContent ?? "";

      void (async () => {
        try {
          await copyText(codeText);
          if (isDisposed || copySequence !== latestCopySequence) {
            return;
          }
          copyLabelElement.textContent = COPY_LABEL_COPIED;
          options.onAnnounce(
            language !== null
              ? `Copied ${language} code to clipboard.`
              : "Copied code to clipboard.",
          );
          scheduleLabelReset();
        } catch {
          if (isDisposed || copySequence !== latestCopySequence) {
            return;
          }
          copyLabelElement.textContent = COPY_LABEL_FAILED;
          options.onAnnounce("Failed to copy code to clipboard.");
          scheduleLabelReset();
        }
      })();
    };

    copyButton.addEventListener("click", handleCopyClick);
    registeredListeners.push({ target: copyButton, listener: handleCopyClick });
  }

  const tableElements = Array.from(container.querySelectorAll("table"));
  for (const tableElement of tableElements) {
    enhanceTable(tableElement, ownerDocument);
  }

  const inputElements = Array.from(container.querySelectorAll("input"));
  for (const inputElement of inputElements) {
    enhanceTaskCheckbox(inputElement, ownerDocument);
  }

  return (): void => {
    if (isDisposed) {
      return;
    }
    isDisposed = true;
    for (const { target, listener } of registeredListeners) {
      target.removeEventListener("click", listener);
    }
    registeredListeners.length = 0;
    for (const timerId of activeTimers) {
      clearTimeout(timerId);
    }
    activeTimers.clear();
  };
}
