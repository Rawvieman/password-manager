import assert from "node:assert/strict";
import { test } from "node:test";
import { commitMatches, newNonce, newPairing, openOnNewDevice, pairCode, sealForNewDevice } from "./pair.js";

const pairId = "6f1c2a0e-4b7d-4e2a-9c1f-0a1b2c3d4e5f";
const secret = crypto.getRandomValues(new Uint8Array(32));

test("a pairing carries account_secret and vk_epoch from O to N", () => {
  const n = newPairing();
  const nO = newNonce();
  assert.ok(commitMatches(n.commit, n.pk, n.nN));
  const code = pairCode(n.pk, n.nN, nO);
  assert.match(code, /^\d{6}$/);
  assert.equal(pairCode(n.pk, n.nN, nO), code);
  const { ct, box } = sealForNewDevice(n.pk, n.commit, nO, pairId, secret, 3);
  assert.deepEqual(openOnNewDevice(n.sk, ct, box, n.commit, nO, pairId), { accountSecret: secret, vkEpoch: 3 });
});

test("a server that swaps the key is caught by the commitment", () => {
  const n = newPairing(), fake = newPairing();
  assert.equal(commitMatches(n.commit, fake.pk, n.nN), false);
  assert.equal(commitMatches(n.commit, n.pk, fake.nN), false);
});

test("the box opens only for this pairing, this nonce and N's key", () => {
  const n = newPairing(), nO = newNonce();
  const { ct, box } = sealForNewDevice(n.pk, n.commit, nO, pairId, secret, 0);
  assert.throws(() => openOnNewDevice(newPairing().sk, ct, box, n.commit, nO, pairId));
  assert.throws(() => openOnNewDevice(n.sk, ct, box, n.commit, newNonce(), pairId));
  assert.throws(() => openOnNewDevice(n.sk, ct, box, n.commit, nO, "00000000-0000-4000-8000-000000000000"));
  const tampered = box.slice(); tampered[30] ^= 1;
  assert.throws(() => openOnNewDevice(n.sk, ct, tampered, n.commit, nO, pairId));
});

test("a different nonce from O gives a different code", () => {
  const n = newPairing();
  const codes = new Set(Array.from({ length: 20 }, () => pairCode(n.pk, n.nN, newNonce())));
  assert.ok(codes.size > 15);
});
