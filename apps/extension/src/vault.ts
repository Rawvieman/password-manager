// Items: pull and decrypt, push with the conflict rule (spec Section 4.5).
import { fromBase64Url, toBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import { decryptItem, encryptItem, type Item } from "@password-manager/sdk/item";
import { pushItem } from "@password-manager/sdk/sync";
import { call, request } from "./api";
import type { Unlocked } from "./session";

export interface Entry {
  id: string;
  version: number;
  item: Item;
}

interface Row {
  item_id: string;
  version: number;
  blob: string; // ciphertext, as the server has it
  deleted: boolean;
  server_seq: number;
}
/** This browser's copy of the vault: the server's rows, still encrypted, and the sync cursor. */
interface Cache {
  cursor: number;
  rows: Record<string, Row>;
}
const PURGED_AFTER = 90 * 864e5; // the server deletes trash this long after it was moved there

/**
 * Live items, and the trash. Fetches only what changed since the last pull (spec Section 4.5) into a
 * local copy that stays encrypted, in chrome.storage.local. If the server can't be reached, it decrypts
 * that copy and says so with `offline`.
 */
export async function pull(u: Unlocked): Promise<{ entries: Entry[]; trashed: Entry[]; unreadable: number; offline: boolean }> {
  const key = `cache:${u.userId}`;
  const cache = ((await chrome.storage.local.get(key))[key] as Cache | undefined) ?? { cursor: 0, rows: {} };
  const vk = fromBase64Url(u.vk);
  const userId = uuidToBytes(u.userId);
  const open = (r: Row) => {
    try {
      return decryptItem(vk, { userId, itemId: uuidToBytes(r.item_id), version: r.version }, fromBase64Url(r.blob));
    } catch {
      return undefined; // tampered with, or not ours: never shown
    }
  };
  let offline = false;
  try {
    const fresh = await call<Row[]>("GET", `/items?since=${cache.cursor}`, undefined, u.token);
    for (const r of fresh) {
      cache.cursor = Math.max(cache.cursor, r.server_seq);
      const old = cache.rows[r.item_id];
      const mine = old && open(old);
      // an older version than this browser has seen, or one that doesn't decrypt, doesn't replace its
      // copy: this browser pushes its copy back as the next version, so every device gets it again
      if (mine && (r.version < old.version || !open(r))) {
        const back = await pushBack(u, vk, userId, r, mine, old.deleted).catch(() => undefined); // offline: next pull
        if (back) cache.rows[r.item_id] = back;
        continue;
      }
      cache.rows[r.item_id] = r;
    }
    if (fresh.length) await chrome.storage.local.set({ [key]: cache });
  } catch (e) {
    if (!(e instanceof TypeError)) throw e; // a 401 and the like still go to the caller
    offline = true;
  }

  const entries: Entry[] = [];
  const trashed: Entry[] = [];
  let unreadable = 0;
  for (const r of Object.values(cache.rows)) {
    const item = open(r);
    if (!item) unreadable += 1;
    else if (r.deleted && Date.now() - item.updated_at > PURGED_AFTER) continue; // gone from the server too
    else (r.deleted ? trashed : entries).push({ id: r.item_id, version: r.version, item });
  }
  vk.fill(0);
  return { entries, trashed, unreadable, offline };
}

async function pushBack(u: Unlocked, vk: Uint8Array, userId: Uint8Array, r: Row, item: Item, deleted: boolean): Promise<Row> {
  const api = (method: string, path: string, body?: unknown) => request(method, path, body, u.token);
  const pushed = await pushItem(api, vk, userId, r.item_id, item, r.version, deleted);
  if (pushed.lost) await keepPrevious(u, vk, r.item_id, pushed.kept, pushed.lost);
  // the pushed row, as this browser's copy; the next pull brings the server's own and replaces it
  const blob = toBase64Url(encryptItem(vk, { userId, itemId: uuidToBytes(r.item_id), version: pushed.version }, pushed.kept));
  return { item_id: r.item_id, version: pushed.version, blob, deleted, server_seq: r.server_seq };
}

// ---- the losing side of a conflict, kept to restore (spec Section 4.5) ---------------
// One per item, in chrome.storage.local, encrypted under vk like the items, with the largest safe
// integer as the version in the associated data: no item gets there, so a kept value can't pass for one.

const previousKey = (u: Unlocked) => `previous:${u.userId}`;
type Previous = Record<string, { blob: string; at: number }>;
const previousBox = (u: Unlocked, id: string) => ({ userId: uuidToBytes(u.userId), itemId: uuidToBytes(id), version: Number.MAX_SAFE_INTEGER });
const same = (a: Item, b: Item) => JSON.stringify({ ...a, updated_at: 0 }) === JSON.stringify({ ...b, updated_at: 0 });

async function keepPrevious(u: Unlocked, vk: Uint8Array, id: string, kept: Item, lost: Item) {
  if (same(kept, lost)) return;
  const all = ((await chrome.storage.local.get(previousKey(u)))[previousKey(u)] ?? {}) as Previous;
  all[id] = { blob: toBase64Url(encryptItem(vk, previousBox(u, id), lost)), at: Date.now() };
  await chrome.storage.local.set({ [previousKey(u)]: all });
}

/** The edit that lost to a newer one for this item, if one was kept. */
export async function previousOf(u: Unlocked, id: string): Promise<{ item: Item; at: number } | undefined> {
  const p = (((await chrome.storage.local.get(previousKey(u)))[previousKey(u)] ?? {}) as Previous)[id];
  if (!p) return undefined;
  const vk = fromBase64Url(u.vk);
  try {
    return { item: decryptItem(vk, previousBox(u, id), fromBase64Url(p.blob)), at: p.at };
  } catch {
    return undefined;
  } finally {
    vk.fill(0);
  }
}

export async function forgetPrevious(u: Unlocked, id: string) {
  const all = ((await chrome.storage.local.get(previousKey(u)))[previousKey(u)] ?? {}) as Previous;
  delete all[id];
  await chrome.storage.local.set({ [previousKey(u)]: all });
}

/** Saves a new or changed item. If another device changed it meanwhile, the newer edit wins and the other comes back as `lost`. */
export async function save(u: Unlocked, entry: Entry | null, item: Item, deleted = false, keep?: Item) {
  const vk = fromBase64Url(u.vk);
  try {
    const api = (method: string, path: string, body?: unknown) => request(method, path, body, u.token);
    const id = entry?.id ?? crypto.randomUUID();
    const pushed = await pushItem(api, vk, uuidToBytes(u.userId), id, item, entry?.version ?? 0, deleted);
    // `keep`: what a restore replaced, so it can be swapped back
    const lost = pushed.lost ?? keep;
    if (lost) await keepPrevious(u, vk, id, pushed.kept, lost);
    return { entry: { id, version: pushed.version, item: pushed.kept }, lost: pushed.lost };
  } finally {
    vk.fill(0);
  }
}
