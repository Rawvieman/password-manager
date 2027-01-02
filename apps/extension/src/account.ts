import * as opaque from "@serenity-kit/opaque";
import { fromBase64Url, toBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import {
  deriveAccountSecret,
  generateVaultKey,
  opaqueInput,
  recoveryHash,
  recoveryToken,
  vaultKeyToMnemonic,
} from "@password-manager/sdk/key";
import { decryptItem, encryptItem } from "@password-manager/sdk/item";
import { deriveKek, wrapVaultKey } from "@password-manager/sdk/wrap";
import { ApiError, call, post, serverUrl } from "./api";
import { enrollStay, proveLogin, type Unlocked } from "./session";
import type { SetupKey } from "./storage";

export interface NewVault {
  vk: Uint8Array;
  userId: string;
  mnemonic: string;
}

/** Step 1 of registration: the vault key and its 24 words, before anything is sent. */
export function newVault(): NewVault {
  const vk = generateVaultKey();
  return { vk, userId: crypto.randomUUID(), mnemonic: vaultKeyToMnemonic(vk) };
}

/** OPAQUE registration for this password: the record for the server, and the key that wraps vk. */
async function opaqueRegister(email: string, accountSecret: Uint8Array, password: string) {
  await opaque.ready;
  const input = opaqueInput(accountSecret, password);
  const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password: input });
  const { registration_response } = await post<{ registration_response: string }>("/register/start", {
    email,
    registration_request: registrationRequest,
  });
  const { registrationRecord, exportKey } = opaque.client.finishRegistration({
    clientRegistrationState,
    registrationResponse: registration_response,
    password: input,
    keyStretching: "memory-constrained",
  });
  const ek = fromBase64Url(exportKey);
  const kek = deriveKek(ek);
  ek.fill(0);
  return { record: registrationRecord, kek };
}

/** Steps 2 and 3: OPAQUE registration, then one request that creates the user. Returns account_secret. */
export async function register(email: string, password: string, vault: NewVault): Promise<Uint8Array> {
  const accountSecret = deriveAccountSecret(vault.vk);
  const { record, kek } = await opaqueRegister(email, accountSecret, password);
  await post("/register/finish", {
    user_id: vault.userId,
    email,
    opaque_record: record,
    wrapped_vk: toBase64Url(wrapVaultKey(kek, vault.vk, uuidToBytes(vault.userId))),
    recovery_hash: toBase64Url(recoveryHash(recoveryToken(vault.vk, 0))),
  });
  kek.fill(0);
  return accountSecret;
}

/** Master password change (spec 4.8): a new OPAQUE record and vk re-wrapped, sent with proof of the
 * current password. vk, account_secret and the recovery phrase stay the same. */
export async function changePassword(current: string, next: string, key: SetupKey, u: Unlocked) {
  const proof = await proveLogin(current, key); // WrongPassword if it isn't
  const { record, kek } = await opaqueRegister(key.email, fromBase64Url(key.accountSecret), next);
  const vk = fromBase64Url(u.vk);
  const wrapped = toBase64Url(wrapVaultKey(kek, vk, uuidToBytes(u.userId)));
  vk.fill(0);
  kek.fill(0);
  await post("/password", { login_id: proof.login_id, ke3: proof.ke3, opaque_record: record, wrapped_vk: wrapped }, u.token);
  // the server dropped every "stay unlocked" key, this browser's too
  const { stayUnlocked } = await chrome.storage.local.get("stayUnlocked");
  if (stayUnlocked) await enrollStay(u).catch((e) => console.error("stay unlocked:", e));
}

/** The 24 words didn't match this account: wrong or old words, or another email. */
export class WrongPhrase extends Error {}

/** Recovery (spec 4.9): the recovery phrase sets a new master password. vk and account_secret stay
 * the same, so the logins and other browsers' setup keys keep working. Returns this browser's setup key. */
export async function recoverAccount(email: string, vk: Uint8Array, password: string): Promise<SetupKey> {
  const pre = await post<{ vk_epoch: number; recovery_epoch: number }>("/pre-login", { email });
  const token = toBase64Url(recoveryToken(vk, pre.recovery_epoch));
  const asked = <T>(p: Promise<T>) =>
    p.catch((e) => {
      throw e instanceof ApiError && e.status === 401 ? new WrongPhrase() : e;
    });
  // step 1 proves the words and gives user_id, which wrapped_vk is bound to
  const { user_id } = await asked(post<{ user_id: string }>("/recover/start", { email, recovery_token: token }));
  const accountSecret = deriveAccountSecret(vk);
  const { record, kek } = await opaqueRegister(email, accountSecret, password);
  const wrapped = toBase64Url(wrapVaultKey(kek, vk, uuidToBytes(user_id)));
  kek.fill(0);
  await asked(
    post("/recover/finish", {
      email,
      recovery_token: token,
      opaque_record: record,
      wrapped_vk: wrapped,
      // the token just sent dies with this request; the next recovery needs the next one
      recovery_hash_next: toBase64Url(recoveryHash(recoveryToken(vk, pre.recovery_epoch + 1))),
    }),
  );
  return { email, accountSecret: toBase64Url(accountSecret), vkEpoch: pre.vk_epoch, server: await serverUrl() };
}

/** An item on the server doesn't decrypt with this vault key, so it can't be carried over. */
export class UnreadableItems extends Error {}

/** Vault key rotation (spec 4.10): every item re-encrypted under vkNew, then one request that swaps
 * the key, the OPAQUE record and the recovery hash together. If another browser changed an item
 * meanwhile the server refuses it all, and this pulls and tries again with the same vkNew, whose
 * words the user has already written down. Returns the new setup key. */
export async function rotateVault(password: string, key: SetupKey, u: Unlocked, vkNew: Uint8Array): Promise<SetupKey> {
  const vk = fromBase64Url(u.vk);
  const userId = uuidToBytes(u.userId);
  const accountSecret = deriveAccountSecret(vkNew);
  try {
    for (let attempt = 1; ; attempt++) {
      const rows = await call<{ item_id: string; version: number; blob: string }[]>("GET", "/items?since=0", undefined, u.token);
      const items = rows.map((r) => {
        const itemId = uuidToBytes(r.item_id);
        let item;
        try {
          item = decryptItem(vk, { userId, itemId, version: r.version }, fromBase64Url(r.blob));
        } catch {
          throw new UnreadableItems();
        }
        const version = r.version + 1;
        return { item_id: r.item_id, version, blob: toBase64Url(encryptItem(vkNew, { userId, itemId, version }, item)) };
      });
      const proof = await proveLogin(password, key); // WrongPassword if it isn't; a login_id lasts 60 s
      const { record, kek } = await opaqueRegister(key.email, accountSecret, password);
      const wrapped = toBase64Url(wrapVaultKey(kek, vkNew, userId));
      kek.fill(0);
      try {
        const { vk_epoch } = await post<{ vk_epoch: number }>(
          "/rotate",
          {
            login_id: proof.login_id,
            ke3: proof.ke3,
            opaque_record: record,
            wrapped_vk: wrapped,
            recovery_hash: toBase64Url(recoveryHash(recoveryToken(vkNew, 0))),
            items,
          },
          u.token,
        );
        return { ...key, accountSecret: toBase64Url(accountSecret), vkEpoch: vk_epoch };
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 409 && attempt < 3)) throw e;
      }
    }
  } finally {
    vk.fill(0);
    accountSecret.fill(0);
  }
}
