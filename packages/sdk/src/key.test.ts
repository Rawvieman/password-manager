import { test } from "node:test";
import assert from "node:assert/strict";
import { bytesToHex } from "@noble/hashes/utils.js";
import {
  deriveAccountSecret,
  generateVaultKey,
  mnemonicToVaultKey,
  opaqueInput,
  recoveryHash,
  recoveryToken,
  vaultKeyToMnemonic,
} from "./key.js";

const vk = new Uint8Array(32).fill(7);

test("vault key is 32 random bytes", () => {
  assert.equal(generateVaultKey().length, 32);
  assert.notDeepEqual(generateVaultKey(), generateVaultKey());
});

test("mnemonic matches the official BIP39 test vector", () => {
  assert.equal(
    vaultKeyToMnemonic(new Uint8Array(32)),
    "abandon ".repeat(23) + "art",
  );
});

test("mnemonic round trips, ignoring extra spaces and capitals", () => {
  const words = vaultKeyToMnemonic(vk);
  assert.equal(words.split(" ").length, 24);
  assert.deepEqual(mnemonicToVaultKey(words), vk);
  assert.deepEqual(
    mnemonicToVaultKey(
      "  " + words.toUpperCase().replaceAll(" ", "   ") + "\n",
    ),
    vk,
  );
});

test("bad mnemonics are rejected", () => {
  assert.throws(() => mnemonicToVaultKey("abandon ".repeat(24))); // bad checksum
  assert.throws(() => mnemonicToVaultKey("abandon ".repeat(11) + "about")); // valid 12-word phrase, wrong length
  assert.throws(() => mnemonicToVaultKey("abandon ".repeat(23) + "notaword"));
});

test("account secret matches the fixed vector", () => {
  assert.equal(
    bytesToHex(deriveAccountSecret(vk)),
    "cb02b43eb717d7ba57c628df659077f394685f451efc86313cc8bf450abd4a04",
  );
});

test("opaque input is the 43-character secret followed by the NFKC password", () => {
  const secret = deriveAccountSecret(vk);
  assert.equal(
    opaqueInput(secret, "pw"),
    "ywK0PrcX17pXxijfZZB385RoX0Ue_IYxPMi_RQq9SgQ" + "pw",
  );
  // "é" typed as one character, or as "e" plus a combining accent, must give the same input
  assert.equal(
    opaqueInput(secret, "caf\u00e9"),
    opaqueInput(secret, "cafe\u0301"),
  );
});

test("recovery token matches the fixed vectors and changes with the epoch", () => {
  const t0 = recoveryToken(vk, 0);
  const t1 = recoveryToken(vk, 1);
  assert.notDeepEqual(recoveryToken(vk, 256), recoveryToken(vk, 0));
  assert.equal(
    bytesToHex(t0),
    "834136d4a5c31a6cd3cfda28e0ae615608816d23e8c7658e5a67fb0bb248c120",
  );
  assert.equal(
    bytesToHex(t1),
    "8f67921bc2b6ce0eb3f7afd060f21bdeedfe23d692f418702af842f38985194b",
  );
  assert.equal(
    bytesToHex(recoveryHash(t0)),
    "23cee97b8d8b8949fcbda49188f0fd8e09a223d830255dd42b9dfb994927bc48",
  );
});

test("bad inputs are rejected", () => {
  for (const epoch of [-1, 1.5, 2 ** 32])
    assert.throws(() => recoveryToken(vk, epoch));
  assert.throws(() => vaultKeyToMnemonic(new Uint8Array(31)));
  assert.throws(() => deriveAccountSecret(new Uint8Array(16)));
  assert.throws(() => opaqueInput(new Uint8Array(31), "pw"));
});
