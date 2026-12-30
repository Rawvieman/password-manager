// The content script, on every page's top frame (spec Section 4.6). It finds login fields and draws a
// small icon in them, and fills them when the popup says so. The only thing it ever reads is a login
// form's two fields when that form is submitted, for the "Save this login?" prompt.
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
  if (sender.id !== chrome.runtime.id) return;
  if (msg?.type === "offer" && msg.origin === location.origin) return void showOffer(msg);
  if (msg?.type !== "fill") return;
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

// ---- saving: read the two fields only when a login form is submitted --------

let lastSent = 0;
function submitted(from: Element) {
  const scope = from.closest("form") ?? document;
  const passwords = [...scope.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter((f) => f.value);
  // ponytail: on a change-password form the last filled field is taken as the new password
  const pw = passwords.at(-1);
  if (!pw || Date.now() - lastSent < 1000) return;
  lastSent = Date.now();
  // ponytail: sign-ins split over two pages (email first) save with no username
  const username = usernameFor(passwords[0])?.value.trim() ?? "";
  chrome.runtime.sendMessage({ type: "submitted", username, password: pw.value }).catch(() => {});
}
// many sites sign in with a script instead of submitting the form, so their button counts too
const SUBMITTY = /log ?in|sign ?in|sign ?up|continue|next|submit|save|create|register/i;
document.addEventListener("submit", (e) => submitted(e.target as Element), true);
document.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.target as HTMLInputElement).type === "password") submitted(e.target as Element);
}, true);
document.addEventListener("click", (e) => {
  const b = (e.target as Element).closest?.<HTMLElement>('button, input[type="submit"], [role="button"]');
  if (b && (b.matches('input[type="submit"], button:not([type="button"])') || SUBMITTY.test(b.textContent ?? ""))) submitted(b);
}, true);

let offer: HTMLElement | undefined;
function showOffer(o: { username: string; update: boolean }) {
  offer?.remove();
  const host = document.createElement("div");
  host.style.cssText = "all: initial; position: fixed; top: 16px; right: 16px; z-index: 2147483647;";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    .card { box-sizing: border-box; width: 320px; padding: 16px; background: #000; color: #fff; font: 400 14px/1.45 system-ui, sans-serif; border: 1px solid #333; }
    .t { margin: 0 0 2px; font-weight: 600; font-size: 15px; }
    .s { margin: 0 0 14px; color: #bbb; overflow-wrap: anywhere; }
    .b { display: flex; gap: 8px; }
    button { all: initial; box-sizing: border-box; min-height: 36px; padding: 0 14px; font: 500 14px system-ui, sans-serif; cursor: pointer; border: 1px solid #76e1d6; }
    .yes { background: #76e1d6; color: #000; }
    .no { color: #76e1d6; }
    button:hover { background: #fff; border-color: #fff; color: #000; }
    button:focus-visible { outline: 2px solid #fff; outline-offset: 2px; }
  </style>
  <div class="card" role="region" aria-label="Password manager" aria-live="polite">
    <p class="t">${o.update ? "Update the saved password?" : "Save this login?"}</p>
    <p class="s"></p>
    <div class="b"><button class="yes" type="button">${o.update ? "Update" : "Save"}</button><button class="no" type="button">Not now</button></div>
  </div>`;
  const $ = (s: string) => root.querySelector<HTMLElement>(s)!;
  $(".s").textContent = `${o.username || "No username"} · ${location.host}`; // page data: text, never HTML
  const done = (text: string) => {
    $(".t").textContent = text;
    $(".s").remove();
    $(".b").remove();
    setTimeout(() => host.remove(), 2500);
  };
  $(".yes").addEventListener("click", async () => {
    const r = await chrome.runtime.sendMessage({ type: "save-offer" }).catch(() => undefined);
    done(r?.ok ? (o.update ? "Password updated." : "Login saved.") : r?.locked ? "Unlock the extension, then submit again." : "Couldn't save it. Try again from the popup.");
  });
  $(".no").addEventListener("click", () => {
    chrome.runtime.sendMessage({ type: "dismiss-offer" }).catch(() => {});
    host.remove();
  });
  document.documentElement.append(host);
  offer = host;
}
