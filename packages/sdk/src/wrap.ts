import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concatBytes, managedNonce } from "@noble/ciphers/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { assertLength, utf8 } from "./bytes.js";

const KEK_INFO = "pm/vk-wrap/v1";
const WRAP_AD_PREFIX = "pm/vk/v1";
const DEVICE_AD_PREFIX = "pm/vk-device/v1"; // "stay unlocked": vk under a random key the server keeps
const NO_SALT = new Uint8Array(0);

// XChaCha20-Poly1305 with the nonce handled for us: encrypt picks a random
// 24-byte nonce and puts it in front, decrypt reads it back off the front.
const aead = managedNonce(xchacha20poly1305);

const associatedData = (userId: Uint8Array, prefix = WRAP_AD_PREFIX) => {
  assertLength(userId, 16, "user id");
  return concatBytes(utf8(prefix), userId);
};

export const deriveKek = (exportKey: Uint8Array): Uint8Array => {
  assertLength(exportKey, 64, "export key");
  return hkdf(sha256, exportKey, NO_SALT, utf8(KEK_INFO), 32);
};

export const wrapVaultKey = (
  kek: Uint8Array,
  vk: Uint8Array,
  userId: Uint8Array,
): Uint8Array => {
  assertLength(kek, 32, "KEK");
  assertLength(vk, 32, "vault key");
  return aead(kek, associatedData(userId)).encrypt(vk);
};

export const unwrapVaultKey = (
  kek: Uint8Array,
  wrapped: Uint8Array,
  userId: Uint8Array,
): Uint8Array => {
  assertLength(kek, 32, "KEK");
  return aead(kek, associatedData(userId)).decrypt(wrapped);
};

/** "Stay unlocked on this device": vk saved in the browser, under a random key only the server holds. */
export const wrapForDevice = (key: Uint8Array, vk: Uint8Array, userId: Uint8Array): Uint8Array => {
  assertLength(key, 32, "device key");
  assertLength(vk, 32, "vault key");
  return aead(key, associatedData(userId, DEVICE_AD_PREFIX)).encrypt(vk);
};

export const unwrapForDevice = (key: Uint8Array, wrapped: Uint8Array, userId: Uint8Array): Uint8Array => {
  assertLength(key, 32, "device key");
  return aead(key, associatedData(userId, DEVICE_AD_PREFIX)).decrypt(wrapped);
};
