// The content script, on every page's top frame (spec Section 4.6). It finds login fields and draws a
// small icon in them, and fills them when the popup says so. It reads and sends nothing until then.
// No imports: content scripts can't be modules.

const ICON = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/></svg>`;
const SIZE = 24;
const badges = new Map<HTMLInputElement, HTMLElement>();

const visible = (el: HTMLElement) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
const passwordFields = () => [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter(visible);

/** The username field for a password field: the last visible text-like input before it, in its form. */
function usernameFor(pw: HTMLInputElement) {
  const inputs = [...(pw.form ?? document).querySelectorAll<HTMLInputElement>("input")];
  return inputs
    .filter((i) => ["text", "email", "tel", ""].includes(i.getAttribute("type") ?? "") && visible(i))
    .filter((i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING)
    .at(-1);
}

function badge() {
  const host = document.createElement("div");
  host.style.cssText = `all: initial; position: absolute; z-index: 2147483647; width: ${SIZE}px; height: ${SIZE}px;`;
  // closed, so the page's scripts and styles can't reach inside
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    button { all: initial; display: grid; place-items: center; width: ${SIZE}px; height: ${SIZE}px; background: #76e1d6; color: #000; cursor: pointer; }
    button:hover, button:focus-visible { background: #000; color: #76e1d6; outline: none; }
  </style><button type="button" title="Fill with Password Manager" aria-label="Fill with Password Manager">${ICON}</button>`;
  root.querySelector("button")!.addEventListener("click", (event) => {
    event.preventDefault();
    event.stopPropagation();
    chrome.runtime.sendMessage({ type: "open-popup" });
  });
  document.documentElement.append(host);
  return host;
}

function place() {
  for (const [field, host] of badges) {
    if (!field.isConnected) {
      host.remove();
      badges.delete(field);
      continue;
    }
    const r = field.getBoundingClientRect();
    host.hidden = !visible(field) || r.width < SIZE * 3;
    host.style.top = `${r.top + scrollY + (r.height - SIZE) / 2}px`;
    host.style.left = `${r.right + scrollX - SIZE - 6}px`;
  }
}

function scan() {
  for (const pw of passwordFields()) {
    // ponytail: sign-up and change-password forms get no icon until the save prompt and generator come here
    if (pw.autocomplete === "new-password") continue;
    for (const field of [usernameFor(pw), pw]) if (field && !badges.has(field)) badges.set(field, badge());
  }
  place();
}

let queued = false;
const later = () => {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => {
    queued = false;
    scan();
  });
};
new MutationObserver(later).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden"] });
addEventListener("resize", later);
addEventListener("scroll", later, { capture: true, passive: true });
scan();

/** Sets a value the way typing would, so pages built with React and similar frameworks notice it. */
function type(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || msg?.type !== "fill") return;
  // the popup checked the origin when it opened; the tab may have moved on since
  if (location.origin !== msg.origin) return reply({ filled: false });
  const pw = passwordFields().find((f) => f === document.activeElement) ?? passwordFields()[0];
  if (!pw) return reply({ filled: false });
  const user = usernameFor(pw);
  if (user && msg.username) type(user, msg.username);
  type(pw, msg.password);
  pw.focus();
  reply({ filled: true });
});
