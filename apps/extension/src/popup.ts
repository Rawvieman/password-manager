// The two-column popup: unlock, the vault list, an item, add and edit.
import { generatePassword } from "@password-manager/sdk/generate";
import { bestMatch } from "@password-manager/sdk/match";
import type { Item } from "@password-manager/sdk/item";
import { ApiError } from "./api";
import { NeedsSetup, WrongPassword, getUnlocked, lock, touch, unlock, type Unlocked } from "./session";
import { getSetupKey, type SetupKey } from "./storage";
import { pendingRequest, type Request } from "./pairing";
import { $, PADLOCK, clearClipboardSoon, clearError, drawCells, esc, fieldError, scramble, transition } from "./ui";
import { forgetPrevious, previousOf, pull, save, type Entry } from "./vault";

const $$ = <T extends HTMLElement = HTMLElement>(selector: string) => [...document.querySelectorAll<T>(selector)];
const icon = (name: string) => `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`;
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const MOD = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘" : "Ctrl";
const DAY = 864e5;

const host = (url: string) => {
  try {
    return new URL(url).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
};
const urlOf = (item: Item) => item.urls[0] ?? "";
// A password with digits and symbols coloured, so it's easy to read back or type.
const charsHtml = (password: string) =>
  `<span class="chars">${[...password]
    .map((c) => (/[0-9]/.test(c) ? `<span class="d">${esc(c)}</span>` : /[a-z]/i.test(c) ? esc(c) : `<span class="s">${esc(c)}</span>`))
    .join("")}</span>`;
const ago = (ts: number) => {
  const days = Math.floor((Date.now() - ts) / DAY);
  if (days < 1) return "today";
  if (days < 2) return "yesterday";
  if (days < 60) return `${days} days ago`;
  if (days < 730) return `${Math.floor(days / 30)} months ago`;
  return `${Math.floor(days / 365)} years ago`;
};

// Site icons from Chrome's own favicon cache: no network request, so no one learns which sites you have.
function avatar(item: Item, cls = "avatar") {
  const letter = esc((item.name[0] ?? "?").toUpperCase());
  const url = urlOf(item);
  if (!/^https:/.test(url)) return `<span class="${cls}" aria-hidden="true">${letter}</span>`;
  const src = chrome.runtime.getURL(`/_favicon/?pageUrl=${encodeURIComponent(url)}&size=32`);
  return `<span class="${cls} has-icon" aria-hidden="true"><img src="${esc(src)}" alt="" width="20" height="20" data-letter="${letter}"></span>`;
}
document.addEventListener(
  "error",
  (event) => {
    const img = event.target as HTMLImageElement;
    if (!img.matches?.(".avatar img")) return;
    img.parentElement!.classList.remove("has-icon");
    img.parentElement!.append(img.dataset.letter!);
    img.remove();
  },
  true,
);

// ---- state -----------------------------------------------------------------

let key: SetupKey | undefined;
let session: Unlocked | undefined;
let entries: Entry[] = [];
let trashed: Entry[] = [];
let offline = false; // showing this browser's copy because the server can't be reached
let current: Entry | null = null; // open in the right-hand pane
let editing: Entry | null = null; // being edited; null for a new one
let site = ""; // the active tab's host, for "logins for this site"
let siteOrigin = ""; // and its exact origin, which autofill matches
let genReturn = "v-vault"; // the generator's Back: the vault tab, or the edit form it's picking for

const byId = (id: string) => entries.find((e) => e.id === id)!;

function announce(text: string) {
  $("#announce").textContent = "";
  requestAnimationFrame(() => ($("#announce").textContent = text));
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
function toast(text: string, action?: { label: string; run: () => void }) {
  clearTimeout(toastTimer);
  $("#toast-text").textContent = text;
  $("#toast-extra").textContent = "";
  const button = $("#toast-action");
  button.hidden = !action;
  if (action) {
    button.textContent = action.label;
    button.onclick = () => {
      $("#toast").hidden = true;
      action.run();
    };
  }
  $("#toast-drain").hidden = true;
  $("#toast").hidden = false;
  announce(text);
  toastTimer = setTimeout(() => ($("#toast").hidden = true), action ? 6000 : 4000);
}

function nudge(el: HTMLElement, name: string) {
  el.classList.remove(name);
  void el.offsetWidth; // restart the animation
  el.classList.add(name);
  el.addEventListener("animationend", () => el.classList.remove(name), { once: true });
}

/** The list stays on the left once unlocked; every other view opens in the right-hand pane. */
function show(id: string, focus?: HTMLElement) {
  for (const view of $$(".view")) view.hidden = view.id !== id;
  if (id !== "v-locked") {
    $("#v-vault").hidden = false;
    $("#v-none").hidden = id !== "v-vault";
  }
  $("#tabs").hidden = id === "v-locked";
  const tabId = id === "v-gen" && genReturn !== "v-edit" ? "v-gen" : "v-vault";
  for (const tab of $$("[data-tab]")) {
    if (tab.dataset.tab !== tabId) {
      tab.removeAttribute("aria-current");
      continue;
    }
    tab.setAttribute("aria-current", "page");
    $("#rail-marker").style.transform = `translateY(${tab.offsetTop}px)`;
    $("#rail-marker").style.height = `${tab.offsetHeight}px`;
  }
  markSelected();
  (focus ?? $(`#${id} h1`))?.focus();
}

function markSelected() {
  const open = !$("#v-item").hidden && current;
  for (const row of $$("[data-open]")) {
    if (open && row.dataset.open === current!.id) row.setAttribute("aria-current", "true");
    else row.removeAttribute("aria-current");
  }
}

/** Anything that fails with 401 means the session ended: lock, and say why. */
async function guard<T>(work: () => Promise<T>): Promise<T | undefined> {
  try {
    if (session) await touch(session);
    return await work();
  } catch (e) {
    if ((e instanceof ApiError && e.status === 401) || /: 401$/.test(String((e as Error).message))) {
      // sessions last 24 hours; with "Stay unlocked" a new one comes from this browser's saved key
      await chrome.storage.session.remove("unlocked");
      if (await getUnlocked()) return void location.reload();
      await lock();
      session = undefined;
      showLocked("Your session ended. Unlock to keep going.");
      return undefined;
    }
    console.error(e);
    toast(e instanceof TypeError ? "Can't reach the server. Try again in a moment." : "Something went wrong. Try again.");
    return undefined;
  }
}

// ---- locked ----------------------------------------------------------------

function showLocked(notice = "") {
  current = editing = null;
  setBusy(false);
  $<HTMLInputElement>("#master").value = "";
  entries = [];
  $("#lock-cells").classList.remove("open");
  $("#lock-notice").textContent = notice;
  $("#lock-notice").hidden = !notice;
  const hasAccount = Boolean(key);
  $("#lock-title").textContent = hasAccount ? "Locked." : "Hello.";
  $("#who").textContent = key?.email ?? "No account on this browser yet.";
  for (const el of $$("#unlock-form .bottom > .field-group:not(#email-group), #unlock-btn")) el.hidden = !hasAccount;
  $("#setup-link").textContent = hasAccount ? "New here? Create an account" : "Create an account";
  $("#setup-link").className = hasAccount ? "link" : "btn block";
  $("#device-link").hidden = hasAccount;
  $("#recover-link").hidden = !hasAccount;
  show("v-locked", hasAccount ? $("#master") : $("#setup-link"));
}

function setBusy(busy: boolean) {
  $("#unlock-form").setAttribute("aria-busy", String(busy));
  $("#lock-cells").classList.toggle("busy", busy);
  $("#lock-title").textContent = busy ? "Unlocking…" : "Locked.";
  $<HTMLInputElement>("#master").disabled = busy;
  $<HTMLButtonElement>("#unlock-btn").disabled = busy;
  $("#unlock-btn").textContent = busy ? "Checking your password" : "Unlock";
  $("#unlock-status").textContent = busy ? "This takes a second on purpose: it makes guessing slow." : "";
}

$("#unlock-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const master = $<HTMLInputElement>("#master");
  if (!master.value) return void fieldError(master, "Enter your master password.").focus();
  clearError(master);
  setBusy(true);
  try {
    session = await unlock(master.value, key!);
  } catch (e) {
    setBusy(false);
    const message =
      e instanceof WrongPassword
        ? "That password didn't unlock the vault. Check Caps Lock and try again."
        : e instanceof NeedsSetup
          ? "Your recovery phrase was replaced on another browser. Set up this browser again, with the new words or from that browser."
          : e instanceof ApiError && e.status === 429
            ? `Too many tries. Wait ${e.retryAfter || "a few"} seconds and try again.`
            : e instanceof TypeError
              ? "Can't reach the server. Check your connection and try again."
              : "Couldn't unlock. Try again in a moment.";
    if (!(e instanceof WrongPassword)) console.error(e);
    if (e instanceof NeedsSetup) {
      $("#device-link").textContent = "Set up this browser again";
      $("#device-link").hidden = false;
    }
    nudge($("#lock-cells"), "wrong");
    nudge(master.closest<HTMLElement>(".with-toggle")!, "shake");
    return void fieldError(master, message).focus();
  }
  // the form stays as it is until the vault is on screen; then the shackle opens and the lock screen lifts away
  if (await openVault(true)) return;
  setBusy(false); // couldn't load the vault: the password stays, so Unlock can be pressed again
});

async function openVault(animate: boolean): Promise<boolean> {
  const got = await guard(() => pull(session!));
  if (!got) return false;
  if (animate && !reducedMotion()) {
    $("#lock-cells").classList.remove("busy");
    $("#lock-cells").classList.add("open");
    await sleep(380);
  }
  entries = got.entries;
  trashed = got.trashed;
  offline = got.offline;
  if (got.unreadable) console.warn(`${got.unreadable} items couldn't be decrypted and are hidden`);
  $<HTMLInputElement>("#q").value = "";
  renderList();
  if (animate) nudge($("#list"), "entering");
  current = [...entries].sort((a, b) => fitness(b.item) - fitness(a.item)).find((e) => canFill(e.item)) ?? null;
  if (current) {
    renderItem();
    show("v-item", $("#q"));
  } else show("v-vault", $("#q"));
  renderSync();
  void askPairing();
  const clear = () => ($<HTMLInputElement>("#master").value = "");
  if (!animate || reducedMotion()) {
    clear();
    return true;
  }
  const locked = $("#v-locked");
  locked.hidden = false;
  locked.classList.add("leaving");
  locked.addEventListener(
    "animationend",
    () => {
      locked.classList.remove("leaving");
      locked.hidden = true;
      clear(); // only once it's out of sight
    },
    { once: true },
  );
  return true;
}

function renderSync() {
  const trash = trashed.length ? `<button class="link" type="button" data-go="trash-view">${icon("trash")}Trash · ${trashed.length}</button>` : "";
  const el = $("#sync");
  el.classList.toggle("offline", offline);
  el.innerHTML = offline
    ? `<span class="state">${icon("cloud-off")}<span>Offline<span class="sub">Showing the copy on this device.</span></span></span>
       <button class="btn small" type="button" data-go="retry">Retry</button>`
    : `<span class="state"><i class="dot synced"></i>Synced just now</span>${trash}`;
}

/** Pulls what changed and redraws, keeping the open item open. */
async function resync() {
  const got = await guard(() => pull(session!));
  if (!got) return;
  ({ entries, trashed, offline } = got);
  current = current && (entries.find((e) => e.id === current!.id) ?? null);
  renderList();
  renderSync();
  if (!$("#v-trash").hidden) renderTrash();
  toast(offline ? "Still can't reach the server." : "Synced");
}

// ---- vault list ------------------------------------------------------------

// the same site as the page, like Proton Pass (spec Section 4.6); exact-origin logins sort first
const fitness = (item: Item) => (siteOrigin ? bestMatch(item.urls, siteOrigin) : 0);
const canFill = (item: Item) => fitness(item) > 0;

function rows(list: Entry[]) {
  return `<ul class="rows">${list
    .map(
      (e, n) => `<li style="--n:${n}">
        <button class="row" type="button" data-open="${e.id}">
          ${avatar(e.item)}
          <span class="text"><span class="name">${esc(e.item.name)}</span><span class="user">${esc(e.item.username || host(urlOf(e.item)))}</span></span>
        </button>
        <button class="act reveal-on-hover" type="button" data-copy-row="${e.id}" aria-label="Copy password for ${esc(e.item.name)}" title="Copy password">${icon("key")}</button>
      </li>`,
    )
    .join("")}</ul>`;
}

const HERO_MAX = 3; // the rest of the vault stays in view below
let heroAll = false; // "Show N more" was pressed
const heroShown = (list: Entry[]) => (heroAll ? list : list.slice(0, HERO_MAX));

function siteHero(list: Entry[]) {
  const shown = heroShown(list);
  const more = list.length - shown.length;
  return `<section class="site-hero" aria-labelledby="hero-title">
    <div class="hero-head">
      <p class="eyebrow">On this site</p>
      <h2 id="hero-title" title="${esc(site)}">${esc(site)}</h2>
      <span class="hero-count" aria-label="${list.length} ${list.length === 1 ? "login" : "logins"}">${list.length}</span>
    </div>
    <ul class="rows hero-rows">${shown
      .map(
        // logins for one site often share a name, so the username leads
        (e) => `<li>
          <button class="row" type="button" data-open="${e.id}">
            ${avatar(e.item)}
            <span class="text"><span class="name">${esc(e.item.username || e.item.name)}</span><span class="user">${esc(e.item.username ? e.item.name : host(urlOf(e.item)))}</span></span>
          </button>
          <button class="hero-fill" type="button" data-fill="${e.id}" aria-label="Fill ${esc(e.item.name)}" title="Fill">${icon("fill")}</button>
        </li>`,
      )
      .join("")}</ul>
    ${more ? `<button class="hero-more" type="button" data-go="hero-more">Show ${more} more</button>` : ""}
  </section>`;
}

let results: Entry[] = []; // what the list shows, in order: arrow keys move through it
function renderList() {
  const query = $<HTMLInputElement>("#q").value.trim().toLowerCase();
  const all = [...entries].sort((a, b) => a.item.name.localeCompare(b.item.name));
  const list = $("#list");
  $(".search").hidden = all.length === 0;
  $("#none-title").textContent = all.length ? "Pick a login." : "Your vault is empty.";

  if (!all.length) {
    results = [];
    list.innerHTML = `<div class="empty">
      <div class="ghost-rows" aria-hidden="true"><i></i><i></i><i></i></div>
      <h2>Nothing here yet.</h2>
      <p class="muted">Add your first login to get started.</p>
      <button class="btn block" type="button" data-go="new">${icon("plus")}Add your first login</button>
      <button class="link" type="button" data-go="import">Or import from another password manager</button>
    </div>`;
    return;
  }

  const found = all.filter((e) => [e.item.name, e.item.username, ...e.item.urls].some((f) => f.toLowerCase().includes(query)));
  if (!found.length) {
    results = [];
    list.innerHTML = `<div class="none">
      <p>No items match “${esc(query)}”.</p>
      <button class="btn ghost small" type="button" data-go="new-named">${icon("plus")}Add “${esc(query)}”</button>
    </div>`;
    announce("No items match");
    return;
  }

  const here = query ? [] : found.filter((e) => canFill(e.item)).sort((a, b) => fitness(b.item) - fitness(a.item));
  const top = heroShown(here);
  results = [...top, ...found.filter((e) => !top.includes(e))];
  list.innerHTML =
    (here.length ? siteHero(here) : "") +
    `<p class="section-label">${query ? `${found.length} ${found.length === 1 ? "result" : "results"}` : `All items · ${found.length}`}</p>${rows(found)}`;
  if (query) announce(`${found.length} ${found.length === 1 ? "result" : "results"}`);
  markSelected();
}

$("#q").addEventListener("input", renderList);

// Focus stays in search; Up/Down open the next result, Enter fills it (or copies its password on other sites).
$("#q").addEventListener("keydown", (event) => {
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    if (!results.length) return;
    event.preventDefault();
    const at = current ? results.indexOf(current) : -1;
    const next = at < 0 ? 0 : (at + (event.key === "ArrowDown" ? 1 : -1) + results.length) % results.length;
    transition(() => {
      current = results[next];
      renderItem();
      show("v-item", $("#q"));
    });
    document.querySelector(`[data-open="${current?.id}"][aria-current]`)?.scrollIntoView({ block: "nearest" });
    announce(`${current!.item.name}, ${current!.item.username}`);
  }
  if (event.key === "Enter" && current && !$("#v-item").hidden) {
    event.preventDefault();
    if (canFill(current.item)) fill(current);
    else copy("Password", current.item.password);
  }
});

// ---- item ------------------------------------------------------------------

function openItem(id: string) {
  current = byId(id);
  renderItem();
  show("v-item");
}

function renderItem() {
  const { item } = current!;
  $("#item-title").textContent = item.name;
  $("#item-avatar").outerHTML = avatar(item, "avatar big").replace("<span ", '<span id="item-avatar" ');
  $("#item-sub").textContent = host(urlOf(item));
  const field = (label: string, value: string) => `<div class="field"><span class="k">${label}</span><span class="v">${value}</span></div>`;
  $("#item-fields").innerHTML = [
    field(
      "Username",
      `<span>${esc(item.username) || '<span class="muted">None</span>'}</span>${
        item.username ? `<button class="act" type="button" data-copy="username" aria-label="Copy username" title="Copy username">${icon("copy")}</button>` : ""
      }`,
    ),
    field(
      "Password",
      `<span class="secret" id="item-password">••••••••••••</span><button class="act" type="button" data-show-password aria-label="Show password" aria-pressed="false" title="Show password">${icon("eye")}</button><button class="act" type="button" data-copy="password" aria-label="Copy password" title="Copy password">${icon("copy")}</button>`,
    ),
    field(
      "Website",
      urlOf(item)
        ? `<a class="link" href="${esc(urlOf(item))}" target="_blank" rel="noopener noreferrer">${esc(host(urlOf(item)) || urlOf(item))}</a>`
        : '<span class="muted">None</span>',
    ),
    item.notes ? field("Notes", `<span>${esc(item.notes)}</span>`) : "",
    field("Changed", `<span class="muted">${ago(item.updated_at)}</span>`),
  ].join("");
  const keys = (k: string[], label: string) => `<span>${k.map((x) => `<kbd>${x}</kbd>`).join("")} ${label}</span>`;
  $("#item-keys").innerHTML = keys(["Enter"], canFill(item) ? "Fill" : "Copy password") + keys([MOD, "E"], "Edit");
  void renderPrevious();
}

/** The edit that lost to a newer one from another device (spec Section 4.5), with Restore. */
async function renderPrevious() {
  const id = current?.id;
  const p = id && (await previousOf(session!, id));
  if (!p || current?.id !== id) return;
  const now = current.item;
  const changed = (["name", "username", "password", "urls", "notes"] as const).filter((k) => JSON.stringify(p.item[k]) !== JSON.stringify(now[k]));
  const words: Record<string, string> = { name: "name", username: "username", password: "password", urls: "website", notes: "notes" };
  const box = document.createElement("div");
  box.className = "field previous";
  box.innerHTML = `<span class="k">Previous version</span><span class="v"><span></span><button class="btn ghost small" type="button" data-previous="restore">Restore</button><button class="btn ghost small" type="button" data-previous="dismiss">Dismiss</button></span>`;
  box.querySelector(".v > span")!.textContent = `Replaced ${ago(p.at)} by a newer edit. Differs in: ${changed.map((k) => words[k]).join(", ") || "nothing"}.`;
  $("#item-fields").prepend(box);
}

async function restorePrevious() {
  const entry = current!;
  const p = await previousOf(session!, entry.id);
  if (!p) return;
  // what's replaced becomes the previous version, so Restore can be undone the same way
  const done = await guard(() => save(session!, entry, { ...p.item, updated_at: Date.now() }, false, entry.item));
  if (!done) return;
  entries = [...entries.filter((e) => e.id !== entry.id), done.entry];
  current = done.entry;
  renderItem();
  renderList();
  toast("Previous version restored");
}

function setEye(button: HTMLElement, shown: boolean) {
  button.setAttribute("aria-pressed", String(shown));
  button.title = shown ? "Hide password" : "Show password";
  button.innerHTML = icon(shown ? "eye-off" : "eye");
}

/** Fills the login into the active tab's top frame. The content script checks the tab is still on this origin. */
async function fill(e: Entry) {
  try {
    const res = await chrome.tabs.sendMessage(
      tab!.id!,
      { type: "fill", origin: siteOrigin, username: e.item.username, password: e.item.password },
      { frameId: 0 },
    );
    if (res?.filled) return window.close();
    toast("No login form on this page.");
  } catch {
    toast("Couldn't reach this page. Reload it and try again.");
  }
}

async function copy(label: string, value: string, button?: HTMLElement) {
  try {
    await navigator.clipboard.writeText(value);
    await clearClipboardSoon();
  } catch {
    return toast("Couldn't copy. Click inside the popup and try again.");
  }
  toast(`${label} copied · clears in 30 s`);
  if (!button) return;
  const html = button.innerHTML;
  button.innerHTML = icon("check");
  button.classList.add("copied");
  setTimeout(() => {
    button.innerHTML = html;
    button.classList.remove("copied");
  }, 1400);
}

async function trash() {
  const entry = current!;
  const done = await guard(() => save(session!, entry, { ...entry.item, updated_at: Date.now() }, true));
  if (!done) return;
  entries = entries.filter((e) => e.id !== entry.id);
  trashed = [done.entry, ...trashed];
  current = null;
  renderList();
  renderSync();
  show("v-vault", $("#q"));
  toast(`Moved ${entry.item.name} to trash`, { label: "Undo", run: () => void restore(done.entry) });
}

/** A normal push with deleted: false (spec Section 4.5). */
async function restore(entry: Entry) {
  const done = await guard(() => save(session!, entry, { ...entry.item, updated_at: Date.now() }));
  if (!done) return;
  trashed = trashed.filter((e) => e.id !== entry.id);
  entries = [...entries.filter((e) => e.id !== entry.id), done.entry];
  renderList();
  renderSync();
  if (!$("#v-trash").hidden) renderTrash();
  toast(`Restored ${entry.item.name}`);
}

// the server purges trash 90 days after deletion; the item's updated_at is when it was moved there
function renderTrash() {
  const left = (e: Entry) => Math.max(1, 90 - Math.floor((Date.now() - e.item.updated_at) / DAY));
  $("#trash-body").innerHTML = trashed.length
    ? `<p class="section-label">Deleted for good after 90 days</p><ul class="rows">${[...trashed]
        .sort((a, b) => b.item.updated_at - a.item.updated_at)
        .map(
          (e) => `<li>
            <span class="row static">
              ${avatar(e.item)}
              <span class="text"><span class="name">${esc(e.item.name)}</span><span class="user">${left(e)} ${left(e) === 1 ? "day" : "days"} left</span></span>
            </span>
            <button class="btn ghost small" type="button" data-restore="${e.id}">Restore</button>
          </li>`,
        )
        .join("")}</ul>`
    : `<div class="none"><p>Trash is empty.</p></div>`;
}

// ---- add / edit ------------------------------------------------------------

const f = <T extends HTMLElement = HTMLInputElement>(id: string) => $<T>(`#f-${id}`);

function openEdit(entry: Entry | null, name = "") {
  editing = entry;
  $("#edit-title").textContent = entry ? `Edit ${entry.item.name}` : "New item";
  f("name").value = entry?.item.name ?? name;
  f("username").value = entry?.item.username ?? "";
  f("password").value = entry?.item.password ?? "";
  f("url").value = entry ? urlOf(entry.item) : name || !site ? "" : siteOrigin;
  f<HTMLTextAreaElement>("notes").value = entry?.item.notes ?? "";
  f("password").type = "password";
  setEye($('[data-reveal="f-password"]'), false);
  clearError(f("name"));
  show("v-edit", f("name"));
}

$("#edit-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = f("name").value.trim();
  if (!name) return void fieldError(f("name"), "Give it a name, like the site it's for.").focus();
  let url = f("url").value.trim();
  if (url && !/^[a-z]+:\/\//i.test(url)) url = `https://${url}`;
  let origin = "";
  try {
    origin = url ? new URL(url).origin : "";
  } catch {
    // not a web address: keep it out of urls, which hold exact origins
  }
  const item: Item = {
    name,
    username: f("username").value.trim(),
    password: f("password").value,
    urls: origin && origin !== "null" ? [origin] : [],
    notes: f<HTMLTextAreaElement>("notes").value.trim(),
    updated_at: Date.now(),
  };
  const button = $<HTMLButtonElement>('#v-edit [type="submit"]');
  button.disabled = true;
  const done = await guard(() => save(session!, editing, item));
  button.disabled = false;
  if (!done) return;
  entries = [...entries.filter((e) => e.id !== done.entry.id), done.entry];
  current = done.entry;
  renderItem();
  renderList();
  show("v-item");
  toast(
    !done.lost ? "Saved"
    : done.entry.item !== item ? "Another device saved a newer version, so that one was kept. Yours is under Previous version."
    : "Saved. Another device's edit is under Previous version.",
  );
});

function back() {
  if (!$("#v-trash").hidden) return show("v-vault", $("#q"));
  if (!$("#v-gen").hidden && genReturn === "v-edit") return show("v-edit", f("password"));
  if (!$("#v-edit").hidden) return editing ? (renderItem(), show("v-item")) : show("v-vault", $("#q"));
}

// ---- generator -------------------------------------------------------------

let generated = "";
function generate() {
  const length = Number($<HTMLInputElement>("#g-len").value);
  const checked = (id: string) => $<HTMLInputElement>(`#g-${id}`).checked;
  const { password, bits } = generatePassword({ length, upper: checked("upper"), digits: checked("digits"), symbols: checked("symbols"), avoidSimilar: checked("similar") });
  generated = password;
  $("#g-len-value").textContent = String(length);
  scramble($("#g-out"), generated, charsHtml);
  const label = bits < 50 ? "Weak" : bits < 80 ? "Fair" : bits < 110 ? "Strong" : "Very strong";
  const lit = Math.min(9, Math.max(1, Math.round(bits / 14))); // all 9 tiles at about 120 bits
  $$("#g-strength i").forEach((tile, i) => tile.classList.toggle("on", i < lit));
  $("#g-strength-text").textContent = `${label} · about ${bits} bits`;
}

function openGenerator(from: string) {
  genReturn = from;
  const picking = from === "v-edit";
  $("#gen-back").hidden = !picking;
  $("#g-use").innerHTML = picking ? "Use this password" : `${icon("copy")}Copy password`;
  generate();
  show("v-gen");
}

for (const id of ["g-len", "g-upper", "g-digits", "g-symbols", "g-similar"]) $(`#${id}`).addEventListener("input", generate);
$("#g-new").addEventListener("click", generate);
$("#g-use").addEventListener("click", () => {
  if (genReturn !== "v-edit") return void copy("Password", generated, $("#g-use"));
  f("password").value = generated;
  show("v-edit", f("password"));
});

// ---- clicks and keys -------------------------------------------------------

async function go(where: string) {
  if (where === "back") return back();
  if (where === "new") return openEdit(null);
  if (where === "hero-more") {
    heroAll = true;
    renderList();
    return $<HTMLElement>(`.hero-rows li:nth-child(${HERO_MAX + 1}) .row`)?.focus();
  }
  if (where === "new-named") return openEdit(null, $<HTMLInputElement>("#q").value.trim());
  if (where === "edit") return openEdit(current);
  if (where === "pick") return openGenerator("v-edit");
  if (where === "trash") return trash();
  if (where === "retry") return resync();
  if (where === "trash-view") return renderTrash(), show("v-trash", $("#v-trash h1"));
  if (where === "setup") return void chrome.tabs.create({ url: chrome.runtime.getURL("setup.html") });
  if (where === "settings") return void chrome.runtime.openOptionsPage();
  if (where === "health") return void chrome.tabs.create({ url: chrome.runtime.getURL("health.html") });
  if (where === "import") return void chrome.tabs.create({ url: chrome.runtime.getURL("import.html") });
  if (where === "device") return void chrome.tabs.create({ url: chrome.runtime.getURL("device.html") });
  if (where === "recover") return void chrome.tabs.create({ url: chrome.runtime.getURL("recover.html") });
  if (where === "lock") {
    const u = session;
    session = undefined;
    showLocked();
    await lock(u);
  }
}

document.addEventListener("click", (event) => {
  const el = (event.target as Element).closest<HTMLElement>("button, a");
  if (!el) return;
  const d = el.dataset;
  if (d.go) transition(() => void go(d.go!));
  else if (d.open) transition(() => openItem(d.open!));
  else if (d.tab === "v-gen") transition(() => openGenerator("v-vault"));
  else if (d.tab) transition(() => show("v-vault", $("#q")));
  else if (d.copyRow) copy("Password", byId(d.copyRow).item.password, el);
  else if (d.fill) fill(byId(d.fill));
  else if (d.restore) restore(trashed.find((e) => e.id === d.restore)!);
  else if (d.previous === "restore") void restorePrevious();
  else if (d.previous === "dismiss") void forgetPrevious(session!, current!.id).then(renderItem);
  else if (d.copy === "username") copy("Username", current!.item.username, el);
  else if (d.copy === "password") copy("Password", current!.item.password, el);
  else if (d.showPassword !== undefined) {
    const shown = el.getAttribute("aria-pressed") !== "true";
    setEye(el, shown);
    $("#item-password").innerHTML = shown ? charsHtml(current!.item.password) : "••••••••••••";
  } else if (d.reveal) {
    const input = $<HTMLInputElement>(`#${d.reveal}`);
    const shown = input.type === "password";
    input.type = shown ? "text" : "password";
    setEye(el, shown);
  }
});

document.addEventListener("keydown", (event) => {
  const unlocked = !$("#tabs").hidden;
  const mod = event.ctrlKey || event.metaKey;
  const active = document.activeElement as HTMLElement;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName) && active !== $("#q");
  if (unlocked && mod && event.key.toLowerCase() === "e" && !$("#v-item").hidden && !typing) {
    event.preventDefault();
    return openEdit(current);
  }
  if (event.key === "Escape" && (!$("#v-edit").hidden || !$("#v-trash").hidden || (!$("#v-gen").hidden && genReturn === "v-edit"))) {
    event.preventDefault();
    return transition(back);
  }
  if (event.key === "/" && unlocked && !typing && active !== $("#q")) {
    event.preventDefault();
    $("#q").focus();
  }
});

// ---- start -----------------------------------------------------------------

// ---- a new browser asking to join (spec Section 4.3.1) -------------------------

let request: Extract<Request, { kind: "code" }> | undefined;

async function askPairing() {
  // a 404: the server doesn't have pairing (a self-hosted one on an older version)
  const r = session && (await pendingRequest(session).catch((e) => {
    if (!(e instanceof ApiError && e.status === 404)) console.error("pairing:", e);
    return undefined;
  }));
  if (!r || r.kind === "mismatch") void chrome.action.setBadgeText({ text: "" });
  if (!r) return;
  if (r.kind === "mismatch") return void toast("A new-browser request didn't check out and was cancelled.");
  request = r;
  $<HTMLInputElement>("#pair-code").value = "";
  clearError($("#pair-code"));
  show("v-pair", $("#pair-code"));
}

$("#pair-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!request) return;
  const input = $<HTMLInputElement>("#pair-code");
  const typed = input.value.replace(/\D/g, "");
  if (typed.length !== 6) return void fieldError(input, "Enter the 6 digits shown on the new browser.").focus();
  const r = request;
  request = undefined;
  void chrome.action.setBadgeText({ text: "" });
  $<HTMLButtonElement>("#pair-approve").disabled = true;
  const ok = await guard(() => r.check(typed));
  $<HTMLButtonElement>("#pair-approve").disabled = false;
  show(current ? "v-item" : "v-vault", $("#q"));
  if (ok === undefined) return;
  toast(ok ? "Approved. Finish on the new browser with your master password." : "Wrong code, so the request was cancelled. Start again on the new browser.");
});

$("#pair-deny").addEventListener("click", async () => {
  const r = request;
  request = undefined;
  void chrome.action.setBadgeText({ text: "" });
  show(current ? "v-item" : "v-vault", $("#q"));
  await r?.cancel();
  toast("Request cancelled.");
});

drawCells($("#lock-cells"), PADLOCK);
drawCells($("#none-cells"), PADLOCK);

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
site = /^https?:/.test(tab?.url ?? "") ? host(tab!.url!) : "";
siteOrigin = site ? new URL(tab!.url!).origin : "";
key = await getSetupKey();
session = key ? await getUnlocked() : undefined;
if (session) await openVault(false);
else showLocked();
