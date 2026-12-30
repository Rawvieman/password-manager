// Device pairing (spec Section 4.3.1): a signed-in device (O) sends account_secret to a new one (N)
// over X-Wing (ML-KEM-768 + X25519), after the user types a 6-digit code from N into O.
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concatBytes, equalBytes, managedNonce } from "@noble/ciphers/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { assertLength, utf8, uuidToBytes } from "./bytes.js";

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const aead = managedNonce(xchacha20poly1305);
const u32be = (n: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
};

export const commitOf = (pk: Uint8Array, nN: Uint8Array) => sha256(concatBytes(utf8("pm/pair-commit/v1"), pk, nN));

/** N: a fresh key pair and nonce, and the commitment it sends first. */
export function newPairing() {
  const { publicKey: pk, secretKey: sk } = xwing.keygen();
  const nN = random(32);
  return { pk, sk, nN, commit: commitOf(pk, nN) };
}

/** O: its nonce, picked before it has seen N's key or nonce. */
export const newNonce = () => random(32);

/** Both: the six digits the user reads on N and types into O. */
export function pairCode(pk: Uint8Array, nN: Uint8Array, nO: Uint8Array) {
  const h = sha256(concatBytes(utf8("pm/pair-code/v1"), pk, nN, nO));
  // 2^32 mod 10^6 leaves a bias far too small to matter for a one-try code
  return String(new DataView(h.buffer, h.byteOffset).getUint32(0) % 1_000_000).padStart(6, "0");
}

/** O: did N reveal the key and nonce it committed to? */
export const commitMatches = (commit: Uint8Array, pk: Uint8Array, nN: Uint8Array) => equalBytes(commitOf(pk, nN), commit);

const boxKey = (ss: Uint8Array, commit: Uint8Array, nO: Uint8Array) =>
  hkdf(sha256, ss, new Uint8Array(0), concatBytes(utf8("pm/pair-key/v1"), commit, nO), 32);
const boxAd = (pairId: string) => concatBytes(utf8("pm/pair/v1"), uuidToBytes(pairId));

/** O, after the typed code matched: account_secret and vk_epoch sealed to N's key. */
export function sealForNewDevice(pk: Uint8Array, commit: Uint8Array, nO: Uint8Array, pairId: string, accountSecret: Uint8Array, vkEpoch: number) {
  assertLength(accountSecret, 32, "account secret");
  const { cipherText: ct, sharedSecret: ss } = xwing.encapsulate(pk);
  const k = boxKey(ss, commit, nO);
  const box = aead(k, boxAd(pairId)).encrypt(concatBytes(accountSecret, u32be(vkEpoch)));
  ss.fill(0);
  k.fill(0);
  return { ct, box };
}

/** N: opens what O sent. Throws if anything was changed on the way. */
export function openOnNewDevice(sk: Uint8Array, ct: Uint8Array, box: Uint8Array, commit: Uint8Array, nO: Uint8Array, pairId: string) {
  const ss = xwing.decapsulate(ct, sk);
  const k = boxKey(ss, commit, nO);
  const plain = aead(k, boxAd(pairId)).decrypt(box);
  ss.fill(0);
  k.fill(0);
  assertLength(plain, 36, "pairing box");
  return { accountSecret: plain.slice(0, 32), vkEpoch: new DataView(plain.buffer, plain.byteOffset).getUint32(32) };
}
