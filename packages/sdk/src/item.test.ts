import { test } from "node:test";
import assert from "node:assert/strict";
import { decryptItem, encryptItem, type Item, type ItemRef } from "./item.js";

const vk = new Uint8Array(32).fill(7);
const ref: ItemRef = {
  userId: new Uint8Array(16).fill(0xaa),
  itemId: new Uint8Array(16).fill(0x11),
  version: 1,
};
const item: Item = {
  name: "Bank",
  username: "alice",
  password: "pässwörd 🔑", // non-ASCII on purpose
  urls: ["https://bank.example"],
  notes: "",
  updated_at: 1766534400000,
};

test("encrypt and decrypt round trip", () => {
  assert.deepEqual(decryptItem(vk, ref, encryptItem(vk, ref, item)), item);
});

test("each encryption uses a fresh nonce", () => {
  assert.notDeepEqual(encryptItem(vk, ref, item), encryptItem(vk, ref, item));
});

test("a blob moved to another item, user, or version is rejected", () => {
  const blob = encryptItem(vk, ref, item);
  const others: ItemRef[] = [
    { ...ref, itemId: new Uint8Array(16).fill(0x22) }, // server swapped two items
    { ...ref, userId: new Uint8Array(16).fill(0xbb) }, // server gave it to another user
    { ...ref, version: 2 }, // server replayed an old version
    { ...ref, version: 2 ** 32 + 1 }, // all 8 bytes of the version must count
  ];
  for (const other of others) assert.throws(() => decryptItem(vk, other, blob));
});

test("a changed byte or the wrong vault key is rejected", () => {
  const blob = encryptItem(vk, ref, item);
  const tampered = blob.slice();
  tampered[30] ^= 1;
  assert.throws(() => decryptItem(vk, ref, tampered));
  assert.throws(() => decryptItem(new Uint8Array(32).fill(8), ref, blob));
});

test("items over the size cap are refused before upload", () => {
  assert.throws(
    () => encryptItem(vk, ref, { ...item, notes: "x".repeat(9000) }),
    /too large/,
  );
});

test("bad versions and lengths are rejected", () => {
  for (const version of [0, -1, 1.5, 2 ** 53]) {
    assert.throws(() => encryptItem(vk, { ...ref, version }, item));
  }
  assert.throws(() =>
    encryptItem(vk, { ...ref, itemId: new Uint8Array(15) }, item),
  );
});
