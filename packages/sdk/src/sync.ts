import { hexToBytes } from "@noble/hashes/utils.js";
import { fromBase64Url, toBase64Url } from "./bytes.js";
import { decryptItem, encryptItem, type Item } from "./item.js";

export type Api = (
  method: string,
  path: string,
  body?: unknown,
) => Promise<Response>;

export interface Pushed {
  /** The version the server now holds. */
  version: number;
  /** The item the server now holds. */
  kept: Item;
  /** The losing side of a conflict, for the "previous value" the user can restore. */
  lost?: Item;
}

/**
 * Stores `item` as the version after `base`, the newest version this device has seen.
 * On 409 it decrypts the server's copy and keeps whichever has the later `updated_at`.
 * If the server's copy wins it's already stored, so nothing is pushed.
 */
export async function pushItem(
  api: Api,
  vk: Uint8Array,
  userId: Uint8Array,
  itemId: string,
  item: Item,
  base: number,
  deleted = false,
): Promise<Pushed> {
  const id = hexToBytes(itemId.replaceAll("-", ""));
  const put = (version: number) =>
    api("PUT", `/items/${itemId}`, {
      version,
      deleted,
      blob: toBase64Url(encryptItem(vk, { userId, itemId: id, version }, item)),
    });
  const res = await put(base + 1);
  if (res.status === 204) return { version: base + 1, kept: item };
  if (res.status !== 409) throw new Error(`push failed: ${res.status}`);

  const current = (await res.json()) as {
    version: number;
    blob: string | null;
  };
  if (current.version < base)
    throw new Error("server returned an older version");

  let theirs: Item | undefined;
  if (current.blob) {
    try {
      theirs = decryptItem(
        vk,
        { userId, itemId: id, version: current.version },
        fromBase64Url(current.blob),
      );
    } catch {
      // a blob that doesn't decrypt is replaced by ours
    }
  }
  if (theirs && theirs.updated_at > item.updated_at) {
    return { version: current.version, kept: theirs, lost: item };
  }

  // Ours wins: push once more on top of theirs. A second 409 means another device is
  // writing this item right now; the caller keeps the edit and the next sync retries.
  const retry = await put(current.version + 1);
  if (retry.status !== 204) throw new Error(`push failed: ${retry.status}`);
  return { version: current.version + 1, kept: item, lost: theirs };
}
