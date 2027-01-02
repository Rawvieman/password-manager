// The service worker: runs when no extension page is open. Pages schedule the alarms; this handles them.
import type { Item } from "@password-manager/sdk/item";
import { generatePassword } from "@password-manager/sdk/generate";
import { bestMatch } from "@password-manager/sdk/match";
import { call } from "./api";
import { getUnlocked, touch } from "./lock";
import { pull, save } from "./vault";

chrome.alarms.onAlarm.addListener(async ({ name }) => {
  if (name === "idle-check") {
    const u = await getUnlocked(); // locks an idle vault
    if (u) await pairingBadge(u);
    else await chrome.alarms.clear("idle-check");
  }
  if (name === "clear-clipboard") {
    // a service worker has no clipboard: a hidden offscreen page clears it as it loads
    // ponytail: clears whatever is there, even if the user copied something else since; reading it first needs clipboardRead
    await chrome.offscreen.createDocument({
      url: "offscreen.html",
      reasons: [chrome.offscreen.Reason.CLIPBOARD],
      justification: "Clear a copied password from the clipboard",
    });
    await chrome.offscreen.closeDocument();
  }
});

// A new device asking to join (spec Section 4.3.1): checked every minute while unlocked, shown as a
// badge on the toolbar icon. The popup asks for the code when it opens.
async function pairingBadge(u: { token: string }) {
  const waiting = await call<{ pair_id: string } | null>("GET", "/pair/pending", undefined, u.token).catch(() => null); // offline, or an older server
  await chrome.action.setBadgeBackgroundColor({ color: "#76e1d6" });
  await chrome.action.setBadgeTextColor({ color: "#000000" });
  await chrome.action.setBadgeText({ text: waiting ? "1" : "" });
  const { name } = chrome.runtime.getManifest();
  await chrome.action.setTitle({ title: waiting ? `${name}: a new device is asking to join` : name });
}

// with "Stay unlocked", Chrome starting again unlocks here and starts the minute check
chrome.runtime.onStartup.addListener(async () => {
  if (await getUnlocked()) await chrome.alarms.create("idle-check", { periodInMinutes: 1 });
});

// The in-field icon opens the popup, where the user picks a login (spec Section 4.6 step 4).
chrome.runtime.onMessage.addListener((msg, sender) => {
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || msg?.type !== "open-popup") return;
  chrome.action.openPopup().catch(() => {}); // another window has focus: nothing to do
});

// ---- "Save this login?" -------------------------------------------------------
// The content script sends a submitted form's two fields. If the vault is unlocked and they're new or
// changed, an offer waits in session storage (memory only) for 5 minutes, keyed by tab. The page is told
// only that there's an offer and for which username; the password never goes back to it.

interface Offer {
  origin: string;
  username: string;
  password: string;
  update?: string; // the item id whose password changed
  at: number;
  loaded?: boolean; // shown again once after the page that follows the submit has loaded
}
const OFFER_MS = 5 * 60_000;
const keyOf = (tabId: number) => `offer:${tabId}`;
async function offerFor(tabId: number, origin?: string) {
  const o = (await chrome.storage.session.get(keyOf(tabId)))[keyOf(tabId)] as Offer | undefined;
  return o && Date.now() - o.at < OFFER_MS && (!origin || o.origin === origin) ? o : undefined;
}
// the username from the first page of a two-page sign-in, for the password page that follows
const stepKey = (tabId: number) => `step:${tabId}`;
async function stepUsername(tabId: number, origin: string) {
  const s = (await chrome.storage.session.get(stepKey(tabId)))[stepKey(tabId)] as { origin: string; username: string; at: number } | undefined;
  return s && Date.now() - s.at < OFFER_MS && bestMatch([s.origin], origin) > 0 ? s.username : "";
}

const tell = (tabId: number, o: Offer) =>
  chrome.tabs.sendMessage(tabId, { type: "offer", origin: o.origin, username: o.username, update: Boolean(o.update) }, { frameId: 0 }).catch(() => {});

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const tabId = sender.tab?.id;
  // where it came from is taken from Chrome, never from the message (spec Section 4.6)
  if (sender.id !== chrome.runtime.id || sender.frameId !== 0 || tabId === undefined || !sender.origin) return;
  const origin = sender.origin;
  if (msg?.type === "username-step" && typeof msg.username === "string") {
    void getUnlocked().then((u) => u && chrome.storage.session.set({ [stepKey(tabId)]: { origin, username: msg.username, at: Date.now() } }));
  } else if (msg?.type === "submitted" && typeof msg.password === "string" && typeof msg.username === "string") {
    void (async () => {
      const u = await getUnlocked();
      if (!u) return; // locked: nothing is kept
      msg.username ||= await stepUsername(tabId, origin);
      const here = (await pull(u)).entries.filter((e) => bestMatch(e.item.urls, origin) > 0);
      const same = here.find((e) => e.item.username === msg.username);
      if (same?.item.password === msg.password || (!msg.username && here.some((e) => e.item.password === msg.password))) return;
      const o: Offer = { origin, username: msg.username, password: msg.password, update: same?.id, at: Date.now() };
      await chrome.storage.session.set({ [keyOf(tabId)]: o });
      await tell(tabId, o);
    })();
  } else if (msg?.type === "generate") {
    // only while unlocked, so the new password can always be saved
    void getUnlocked().then((u) =>
      reply({ locked: !u, logins: [], password: u && generatePassword({ length: 20, upper: true, digits: true, symbols: true, avoidSimilar: false }).password }),
    );
    return true;
  } else if (msg?.type === "generated" && typeof msg.password === "string" && typeof msg.username === "string") {
    // kept as an offer, not shown yet: the submit shows it with the final username, or the next page load does
    void (async () => {
      if (!(await getUnlocked())) return;
      const o: Offer = { origin, username: msg.username || (await stepUsername(tabId, origin)), password: msg.password, at: Date.now() };
      await chrome.storage.session.set({ [keyOf(tabId)]: o });
    })();
  } else if (msg?.type === "matches") {
    // the in-page list: names and usernames only, never passwords (spec Section 4.6 step 3)
    void (async () => {
      const u = await getUnlocked();
      if (!u) return reply({ locked: true, logins: [] });
      const found = (await pull(u)).entries
        .map((e) => ({ e, level: bestMatch(e.item.urls, origin) }))
        .filter((x) => x.level > 0)
        .sort((a, b) => b.level - a.level || a.e.item.name.localeCompare(b.e.item.name));
      reply({ locked: false, logins: found.map(({ e }) => ({ id: e.id, name: e.item.name, username: e.item.username })) });
    })();
    return true;
  } else if (msg?.type === "fill-pick" && typeof msg.id === "string") {
    // the page only names an item; it's filled only if it belongs to the page's own site
    void (async () => {
      const u = await getUnlocked();
      const e = u && (await pull(u)).entries.find((x) => x.id === msg.id);
      if (!u || !e || !bestMatch(e.item.urls, origin)) return reply({ ok: false });
      await touch(u);
      await chrome.tabs.sendMessage(tabId, { type: "fill", origin, username: e.item.username, password: e.item.password }, { frameId: 0 });
      reply({ ok: true });
    })();
    return true;
  } else if (msg?.type === "dismiss-offer") {
    void chrome.storage.session.remove(keyOf(tabId));
  } else if (msg?.type === "save-offer") {
    void (async () => {
      const o = await offerFor(tabId, origin);
      const u = await getUnlocked();
      if (!o || !u) return reply({ ok: false, locked: !u });
      try {
        const entry = o.update ? (await pull(u)).entries.find((e) => e.id === o.update) ?? null : null;
        const item: Item = entry
          ? { ...entry.item, password: o.password, updated_at: Date.now() }
          : { name: new URL(origin).hostname.replace(/^www\./, ""), username: o.username, password: o.password, urls: [origin], notes: "", updated_at: Date.now() };
        await save(u, entry, item);
        await chrome.storage.session.remove(keyOf(tabId));
        reply({ ok: true });
      } catch {
        reply({ ok: false });
      }
    })();
    return true; // replies later
  }
});

// a normal form submit loads a new page: show the offer there too, once
chrome.tabs.onUpdated.addListener(async (tabId, info) => {
  if (info.status !== "complete") return;
  const o = await offerFor(tabId);
  if (!o || o.loaded) return;
  await chrome.storage.session.set({ [keyOf(tabId)]: { ...o, loaded: true } });
  await tell(tabId, o);
});
chrome.tabs.onRemoved.addListener((tabId) => void chrome.storage.session.remove([keyOf(tabId), stepKey(tabId)]));
