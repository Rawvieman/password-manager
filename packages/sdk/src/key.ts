import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes } from "@noble/hashes/utils.js";
import { entropyToMnemonic, mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { assertLength, toBase64Url, utf8 } from "./bytes.js";

const ACCOUNT_SECRET_INFO = "pm/account-secret/v1";
const RECOVERY_INFO_PREFIX = "pm/recovery-auth/v1/";
const NO_SALT = new Uint8Array(0);

const u32be = (n: number): Uint8Array => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error("epoch must be an unsigned 32 bit integer");
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
};

export const generateVaultKey = (): Uint8Array => {
  return randomBytes(32);
};

export const vaultKeyToMnemonic = (vk: Uint8Array): string => {
  assertLength(vk, 32, "vault key");
  return entropyToMnemonic(vk, wordlist);
};

export const mnemonicToVaultKey = (mnemonic: string): Uint8Array => {
  const words = mnemonic.trim().toLowerCase().split(/\s+/);
  if (words.length !== 24) throw new Error("recovery phrase must be 24 words");
  return mnemonicToEntropy(words.join(" "), wordlist);
};

export const deriveAccountSecret = (vk: Uint8Array): Uint8Array => {
  assertLength(vk, 32, "vault key");
  return hkdf(sha256, vk, NO_SALT, utf8(ACCOUNT_SECRET_INFO), 32);
};

export const opaqueInput = (
  accountSecret: Uint8Array,
  password: string,
): string => {
  assertLength(accountSecret, 32, "account secret");
  return toBase64Url(accountSecret) + password.normalize("NFKC");
};

export const recoveryToken = (vk: Uint8Array, epoch: number): Uint8Array => {
  assertLength(vk, 32, "vault key");
  const info = concatBytes(utf8(RECOVERY_INFO_PREFIX), u32be(epoch));
  return hkdf(sha256, vk, NO_SALT, info, 32);
};

export const recoveryHash = (token: Uint8Array): Uint8Array => {
  return sha256(token);
};
