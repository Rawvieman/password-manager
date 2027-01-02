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
import { deriveKek, wrapVaultKey } from "@password-manager/sdk/wrap";
import { ApiError, post, serverUrl } from "./api";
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
