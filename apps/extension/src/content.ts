// The content script, on every page's top frame (spec Section 4.6). It finds login fields and draws a
// small icon in them, and fills them when the popup says so. On sign-up and change-password forms the
// icon suggests a strong password instead. The only thing it ever reads is a login
// form's two fields when that form is submitted, for the "Save this login?" prompt.
// No imports: content scripts can't be modules.

const ICON = `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/></svg>`;
const SIZE = 24;
const badges = new Map<HTMLInputElement, HTMLElement>();

const visible = (el: HTMLElement) => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
const passwordFields = () => [...document.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter(visible);

const textLike = (i: HTMLInputElement) => ["text", "email", "tel", ""].includes((i.getAttribute("type") ?? "").toLowerCase()) && visible(i);

/** The username field for a password field: the last visible text-like input before it, in its form, else on the page. */
function usernameFor(pw: HTMLInputElement) {
  const before = (scope: ParentNode) =>
    [...scope.querySelectorAll<HTMLInputElement>("input")].filter((i) => textLike(i) && i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING).at(-1);
  return before(pw.form ?? document) ?? (pw.form ? before(document) : undefined);
}

/** A field for a new password: sign-up, or the new one on a change-password form. */
function isNew(pw: HTMLInputElement) {
  if (pw.autocomplete === "new-password") return true;
  if (pw.autocomplete === "current-password") return false;
  if (/new|confirm|repeat|retype|again|sign.?up|regist/i.test(`${pw.name} ${pw.id}`)) return true;
  // ponytail: two fields are taken as password and confirm; a current + new form without hints gets the generator on both
  const all = [...(pw.form ?? document).querySelectorAll<HTMLInputElement>('input[type="password"]')].filter(visible);
  return all.length >= 2 && all.indexOf(pw) >= all.length - 2; // a third field, before them, is the current password
}

/** Sign-ins split over two pages (Google, Microsoft, Amazon) ask for the username alone first. */
const USERISH = /user|login|signin|identifier/i;
const NEXTISH = /log ?in|sign ?in|continue|next/i;
function loneUsernames() {
  return [...document.querySelectorAll<HTMLInputElement>("input")].filter((i) => {
    if (!textLike(i)) return false;
    if (/\busername\b/.test(i.autocomplete) || USERISH.test(`${i.name} ${i.id}`)) return true;
    // a bare email field counts only next to a sign-in button, so newsletter boxes don't get an icon
    if (i.type !== "email" && !/email/i.test(`${i.name} ${i.id} ${i.autocomplete}`)) return false;
    const buttons = (i.form ?? document).querySelectorAll<HTMLElement>('button, input[type="submit"], [role="button"]');
    return [...buttons].some((b) => NEXTISH.test(b instanceof HTMLInputElement ? b.value : (b.textContent ?? "")));
  });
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
  // its clicks are handled with the list's, below, before the page can see them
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
  const pws = passwordFields();
  // a sign-up form's email field gets no list: there's nothing saved to fill there yet
  const fields = pws.flatMap((pw) => (isNew(pw) ? [pw] : [usernameFor(pw), pw]));
  for (const field of pws.length ? fields : loneUsernames()) {
    if (!field || badges.has(field)) continue;
    badges.set(field, badge());
    // already focused before it had an icon: an autofocused field, or a login popup that just opened
    if (field === document.activeElement && !menu) void openMenu(field);
  }
  place();
  placeMenu();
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
// runs at document_start so its listeners come before the page's; the fields come later
function start() {
  new MutationObserver(later).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden"] });
  addEventListener("resize", later);
  addEventListener("scroll", later, { capture: true, passive: true });
  scan();
}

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
  // the field the pick was for, else the focused one, else the page's first login form
  const at = [target, document.activeElement].find((f): f is HTMLInputElement => f instanceof HTMLInputElement && badges.has(f));
  target = undefined;
  let pw: HTMLInputElement | undefined, user: HTMLInputElement | undefined;
  if (at?.type === "password") (pw = at), (user = usernameFor(at));
  else if (at) (user = at), (pw = passwordFields().find((p) => usernameFor(p) === at)); // alone on a two-page sign-in
  else (pw = passwordFields()[0]), (user = pw && usernameFor(pw));
  if (!pw && !user) return reply({ filled: false });
  if (user && msg.username) type(user, msg.username);
  if (pw) type(pw, msg.password);
  closeMenu();
  filledAt = Date.now(); // the focus below mustn't reopen the list
  (pw ?? user)!.focus();
  reply({ filled: true });
});

// ---- saving: read the two fields only when a login form is submitted --------

let lastSent = 0;
function submitted(from: Element) {
  const scope = from.closest("form") ?? document;
  const passwords = [...scope.querySelectorAll<HTMLInputElement>('input[type="password"]')].filter((f) => f.value);
  if (!passwords.length) {
    // the first page of a two-page sign-in: the service worker keeps the username for the password page
    const user = loneUsernames().find((i) => scope.contains(i) && i.value.trim());
    if (user) chrome.runtime.sendMessage({ type: "username-step", username: user.value.trim() }).catch(() => {});
    return;
  }
  // ponytail: on a change-password form the last filled field is taken as the new password
  const pw = passwords.at(-1);
  if (!pw || Date.now() - lastSent < 1000) return;
  lastSent = Date.now();
  const username = usernameFor(passwords[0])?.value.trim() ?? "";
  chrome.runtime.sendMessage({ type: "submitted", username, password: pw.value }).catch(() => {});
}
// many sites sign in with a script instead of submitting the form, so their button counts too
const SUBMITTY = /log ?in|sign ?in|sign ?up|continue|next|submit|save|create|register/i;
document.addEventListener("submit", (e) => submitted(e.target as Element), true);
document.addEventListener("keydown", (e) => {
  const t = e.target as HTMLInputElement;
  if (e.key === "Enter" && (t.type === "password" || badges.has(t))) submitted(t);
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

// ---- the in-page list of logins for this site, like Proton Pass -----------------
// Pages often close a login popup on any click outside it, and our list sits outside it. So the list's
// clicks and the field's arrow keys are handled in window capture listeners added at document_start,
// before the page's own, and stopped there: the page never sees them. Focus stays in the field.

interface Match {
  id: string;
  name: string;
  username: string;
}
interface Menu {
  field: HTMLInputElement;
  host: HTMLElement;
  root: ShadowRoot;
  picks: Map<Element, () => void>;
  at: number; // the row the arrow keys are on, -1 for none
}
let menu: Menu | undefined;
let filledAt = 0;
let target: HTMLInputElement | undefined; // the field a pick from the list was for

function closeMenu() {
  menu?.host.remove();
  menu = undefined;
}

function placeMenu() {
  if (!menu) return;
  const r = menu.field.getBoundingClientRect();
  menu.host.style.top = `${r.bottom + 4}px`;
  menu.host.style.left = `${r.left}px`;
}

async function openMenu(field: HTMLInputElement) {
  const before = field.value;
  const suggest = field.type === "password" && isNew(field);
  const r = (await chrome.runtime.sendMessage({ type: suggest ? "generate" : "matches" }).catch(() => undefined)) as
    | { locked: boolean; logins: Match[]; password?: string }
    | undefined;
  // moved on, or typed while the list was loading
  if (!r || document.activeElement !== field || field.value !== before) return;
  closeMenu();
  const host = document.createElement("div");
  host.style.cssText = "all: initial; position: fixed; z-index: 2147483647;";
  const root = host.attachShadow({ mode: "closed" });
  const width = Math.max(field.getBoundingClientRect().width, 280);
  root.innerHTML = `<style>
    .menu { box-sizing: border-box; width: ${width}px; max-height: 280px; overflow: auto; background: #0a0a0a; color: #fff; border: 1px solid #333; font: 400 14px/1.35 system-ui, sans-serif; box-shadow: 0 8px 24px rgba(0,0,0,.35); }
    .head { padding: 8px 12px; color: #a3a3a3; font-size: 12px; letter-spacing: .04em; text-transform: uppercase; border-bottom: 1px solid #262626; }
    .row { box-sizing: border-box; display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 12px; cursor: pointer; }
    .row + .row { border-top: 1px solid #1f1f1f; }
    .row:hover, .row.on { background: #76e1d6; color: #000; }
    .tile { flex: none; display: grid; place-items: center; width: 28px; height: 28px; background: #76e1d6; color: #000; font-weight: 600; }
    .row:hover .tile, .row.on .tile { background: #000; color: #76e1d6; }
    .text { display: grid; min-width: 0; }
    .text span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .user { color: #a3a3a3; font-size: 13px; }
    .row:hover .user, .row.on .user { color: #000; }
    .empty { margin: 0; padding: 10px 12px; color: #a3a3a3; }
    .pw { font-family: ui-monospace, monospace; font-size: 12px; }
  </style><div class="menu" role="listbox" aria-label="Password manager"><div class="head">Password manager</div></div>`;
  const list = root.querySelector(".menu")!;
  const picks = new Map<Element, () => void>();
  const row = (name: string, user: string, onPick: () => void, tile?: string) => {
    const el = document.createElement("div");
    el.className = "row";
    el.setAttribute("role", "option");
    el.innerHTML = `<span class="tile"></span><span class="text"><span class="name"></span><span class="user"></span></span>`;
    // page and item data go in as text, never HTML
    el.querySelector(".tile")!.textContent = tile ?? (name.trim()[0] ?? "?").toUpperCase();
    el.querySelector(".name")!.textContent = name;
    el.querySelector(".user")!.textContent = user;
    picks.set(el, onPick);
    list.append(el);
  };
  const openPopup = () => (closeMenu(), chrome.runtime.sendMessage({ type: "open-popup" }).catch(() => {}));
  if (r.locked) row(suggest ? "Unlock to suggest a password" : "Unlock to fill", "Opens Password manager", openPopup);
  else if (suggest && r.password) {
    const password = r.password;
    row("Use a strong password", password, () => useGenerated(field, password), "+");
    list.querySelector(".row .user")!.classList.add("pw");
  }
  else if (!r.logins.length) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = `No saved logins for ${location.hostname}.`;
    list.append(p);
    row("Open Password manager", "Add one from there", openPopup);
  } else
    for (const l of r.logins)
      row(l.name, l.username || "No username", () => {
        target = field;
        chrome.runtime.sendMessage({ type: "fill-pick", id: l.id }).catch(() => {});
      });
  // inside a native modal dialog, the dialog's top layer would cover anything outside it
  (field.closest("dialog") ?? document.documentElement).append(host);
  menu = { field, host, root, picks, at: -1 };
  placeMenu();
}

/** Fills the new password, and its confirm field, and keeps it in the service worker for the save prompt. */
function useGenerated(field: HTMLInputElement, password: string) {
  const scope = field.form ?? document;
  const news = passwordFields().filter((p) => (p.form ?? document) === scope && isNew(p));
  for (const p of news) type(p, password);
  closeMenu();
  filledAt = Date.now();
  field.focus();
  const username = usernameFor(news[0] ?? field)?.value.trim() ?? "";
  chrome.runtime.sendMessage({ type: "generated", username, password }).catch(() => {});
}

const rowAt = (m: Menu, x: number, y: number) => [...m.picks.keys()].find((el) => el.contains(m.root.elementFromPoint(x, y)));

for (const type of ["pointerdown", "mousedown", "pointerup", "mouseup", "click", "dblclick", "touchstart", "touchend", "contextmenu"]) {
  addEventListener(type, (e) => {
    const icon = [...badges].find(([, h]) => h === e.target)?.[0];
    if (icon) {
      // the key icon: focusing its field opens the list; if it already has focus, open it here
      e.preventDefault();
      e.stopImmediatePropagation();
      if (type !== "click") return;
      if (document.activeElement !== icon) icon.focus();
      else if (!menu) void openMenu(icon);
      return;
    }
    if (!menu || e.target !== menu.host) return;
    e.preventDefault(); // mousedown: the field keeps focus
    e.stopImmediatePropagation();
    if (type === "click") {
      const el = rowAt(menu, (e as MouseEvent).clientX, (e as MouseEvent).clientY);
      if (el) menu.picks.get(el)!();
    }
  }, true);
}

addEventListener("keydown", (e) => {
  if (!menu || e.target !== menu.field || !["ArrowDown", "ArrowUp", "Enter", "Escape"].includes(e.key)) return;
  const rows = [...menu.picks.keys()];
  if (e.key === "Enter" && menu.at < 0) return closeMenu(); // not picking: let the form submit
  e.preventDefault();
  e.stopImmediatePropagation();
  if (e.key === "Escape") return closeMenu();
  if (e.key === "Enter") return menu.picks.get(rows[menu.at])!();
  menu.at = Math.max(-1, Math.min(rows.length - 1, menu.at + (e.key === "ArrowDown" ? 1 : -1)));
  rows.forEach((el, i) => el.classList.toggle("on", i === menu!.at));
  rows[menu.at]?.scrollIntoView({ block: "nearest" });
}, true);

addEventListener("focusin", (e) => {
  const t = e.target as Element;
  if (menu && t !== menu.field) closeMenu();
  if (t instanceof HTMLInputElement && badges.has(t) && !menu && Date.now() - filledAt > 500) void openMenu(t);
}, true);
addEventListener("mousedown", (e) => {
  if (menu && e.target !== menu.field && e.target !== badges.get(menu.field)) closeMenu();
}, true);
// typing means you're not picking from the list
addEventListener("input", (e) => {
  if (menu && e.target === menu.field) closeMenu();
}, true);

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
else start();
