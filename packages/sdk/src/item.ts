import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concatBytes, managedNonce } from "@noble/ciphers/utils.js";
import { assertLength, utf8 } from "./bytes.js";

const ITEM_AD_PREFIX = "pm/item/v1";

export const MAX_BLOB_BYTES = 8 * 1024;

export interface Item {
  name: string;
  username: string;
  password: string;
  urls: string[]; // exact origins, e.g. "https://bank.example"
  notes: string;
  updated_at: number; // ms since 1970, used to settle sync conflicts
}

/** Which item this is. All three go into the associated data. */
export interface ItemRef {
  userId: Uint8Array; // 16 bytes
  itemId: Uint8Array; // 16 bytes
  version: number; // 1, 2, 3, ...
}

const aead = managedNonce(xchacha20poly1305);

const u64be = (n: number): Uint8Array => {
  if (!Number.isSafeInteger(n) || n < 1)
    throw new Error("version must be a positive integer");
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n)); // big-endian by default
  return out;
};

const associatedData = ({ userId, itemId, version }: ItemRef) => {
  assertLength(userId, 16, "user id");
  assertLength(itemId, 16, "item id");
  return concatBytes(utf8(ITEM_AD_PREFIX), userId, itemId, u64be(version));
};

export const encryptItem = (
  vk: Uint8Array,
  ref: ItemRef,
  item: Item,
): Uint8Array => {
  assertLength(vk, 32, "vault key");
  const blob = aead(vk, associatedData(ref)).encrypt(
    utf8(JSON.stringify(item)),
  );
  if (blob.length > MAX_BLOB_BYTES) {
    throw new Error(
      `item is too large: ${blob.length} bytes, max ${MAX_BLOB_BYTES}`,
    );
  }
  return blob;
};

/** Throws if the blob was changed, or belongs to another item, user, or version. */
export const decryptItem = (
  vk: Uint8Array,
  ref: ItemRef,
  blob: Uint8Array,
): Item => {
  assertLength(vk, 32, "vault key");
  const plain = aead(vk, associatedData(ref)).decrypt(blob);
  return JSON.parse(new TextDecoder().decode(plain)) as Item;
};
