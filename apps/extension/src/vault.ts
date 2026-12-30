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

interface Pulled {
  item_id: string;
  version: number;
  blob: string;
  deleted: boolean;
}

// ponytail: pulls everything each time the popup opens; a local cache and ?since= come with offline support
/** Live items, and the trash: deleted items stay readable until the server purges them after 90 days. */
export async function pull(u: Unlocked): Promise<{ entries: Entry[]; trashed: Entry[]; unreadable: number }> {
  const rows = await call<Pulled[]>("GET", "/items?since=0", undefined, u.token);
  const vk = fromBase64Url(u.vk);
  const userId = uuidToBytes(u.userId);
  const entries: Entry[] = [];
  const trashed: Entry[] = [];
  let unreadable = 0;
  for (const r of rows) {
    try {
      (r.deleted ? trashed : entries).push({ id: r.item_id, version: r.version, item: decryptItem(vk, { userId, itemId: uuidToBytes(r.item_id), version: r.version }, fromBase64Url(r.blob)) });
    } catch {
      unreadable += 1; // tampered with, or not ours: never shown
    }
  }
  vk.fill(0);
  return { entries, trashed, unreadable };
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
