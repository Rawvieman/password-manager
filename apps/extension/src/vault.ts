// Items: pull and decrypt, push with the conflict rule (spec Section 4.5).
import { fromBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import { decryptItem, type Item } from "@password-manager/sdk/item";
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
      // an older version than this browser has seen, or one that doesn't decrypt, doesn't replace its copy
      // ponytail: kept, but not yet pushed back as the next version as Section 4.5 asks
      if (old && (r.version < old.version || !open(r))) continue;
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

/** Saves a new or changed item. If another device changed it meanwhile, the newer edit wins and the other comes back as `lost`. */
export async function save(u: Unlocked, entry: Entry | null, item: Item, deleted = false) {
  const vk = fromBase64Url(u.vk);
  try {
    const api = (method: string, path: string, body?: unknown) => request(method, path, body, u.token);
    const id = entry?.id ?? crypto.randomUUID();
    const pushed = await pushItem(api, vk, uuidToBytes(u.userId), id, item, entry?.version ?? 0, deleted);
    return { entry: { id, version: pushed.version, item: pushed.kept }, lost: pushed.lost };
  } finally {
    vk.fill(0);
  }
}
