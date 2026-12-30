import { test } from "node:test";
import assert from "node:assert/strict";
import { bytesToHex } from "@noble/hashes/utils.js";
import { deriveKek, unwrapVaultKey, wrapVaultKey } from "./wrap.js";

const exportKey = new Uint8Array(64).fill(1);
const vk = new Uint8Array(32).fill(7);
const alice = new Uint8Array(16).fill(0xaa);
const bob = new Uint8Array(16).fill(0xbb);
const kek = deriveKek(exportKey);

test("KEK matches the fixed vector", () => {
  assert.equal(
    bytesToHex(kek),
    "e44120e6b5b894e880edf627449bd806a687268f13a049022ccc47f0d058013b",
  );
});

test("wrap and unwrap round trip", () => {
  const wrapped = wrapVaultKey(kek, vk, alice);
  assert.equal(wrapped.length, 24 + 32 + 16); // nonce + ciphertext + tag
  assert.deepEqual(unwrapVaultKey(kek, wrapped, alice), vk);
});

test("each wrap uses a fresh nonce", () => {
  const a = wrapVaultKey(kek, vk, alice);
  const b = wrapVaultKey(kek, vk, alice);
  assert.notDeepEqual(a, b);
  assert.deepEqual(unwrapVaultKey(kek, b, alice), vk);
});

test("wrong KEK is rejected", () => {
  const wrapped = wrapVaultKey(kek, vk, alice);
  const otherKek = deriveKek(new Uint8Array(64).fill(2));
  assert.throws(() => unwrapVaultKey(otherKek, wrapped, alice));
});

test("another user's wrapped key is rejected", () => {
  const wrapped = wrapVaultKey(kek, vk, alice);
  assert.throws(() => unwrapVaultKey(kek, wrapped, bob));
});

test("any changed byte is rejected", () => {
  const wrapped = wrapVaultKey(kek, vk, alice);
  for (const i of [0, 24, wrapped.length - 1]) {
    // nonce, ciphertext, tag
    const tampered = wrapped.slice();
    tampered[i] ^= 1;
    assert.throws(() => unwrapVaultKey(kek, tampered, alice), `byte ${i}`);
  }
  assert.throws(() => unwrapVaultKey(kek, wrapped.slice(0, -1), alice)); // truncated
});

test("wrong lengths are rejected", () => {
  assert.throws(() => deriveKek(new Uint8Array(32)));
  assert.throws(() => wrapVaultKey(kek, new Uint8Array(31), alice));
  assert.throws(() => wrapVaultKey(kek, vk, new Uint8Array(15)));
});

test("a device copy opens only with its key, and isn't a password wrap", async () => {
  const { wrapForDevice, unwrapForDevice } = await import("./wrap.js");
  const randomBytes = (n: number) => crypto.getRandomValues(new Uint8Array(n));
  const vk = randomBytes(32), key = randomBytes(32), user = randomBytes(16);
  const saved = wrapForDevice(key, vk, user);
  assert.deepEqual(unwrapForDevice(key, saved, user), vk);
  assert.throws(() => unwrapForDevice(randomBytes(32), saved, user));
  assert.throws(() => unwrapForDevice(key, saved, randomBytes(16)));
  assert.throws(() => unwrapVaultKey(key, saved, user)); // different associated data
});
