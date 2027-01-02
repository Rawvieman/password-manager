// Unlock and lock, spec Section 4.2. The unlocked vault key lives in chrome.storage.session:
// memory only, gone when the browser closes, and shared by the popup and every extension tab.
// Checking and locking are in lock.ts, so the service worker doesn't load OPAQUE.
import * as opaque from "@serenity-kit/opaque";
import { thisDevice } from "./this-device";
import { fromBase64Url, toBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import { opaqueInput } from "@password-manager/sdk/key";
import { deriveKek, unwrapVaultKey } from "@password-manager/sdk/wrap";
import { post } from "./api";
import { enrollStay, type Unlocked } from "./lock";
import type { SetupKey } from "./storage";

export * from "./lock";

export class WrongPassword extends Error {}
/** The vault key was rotated on another device: this browser has to set up again (Section 4.3). */
export class NeedsSetup extends Error {}

/** An OPAQUE login up to KE3, not sent: login/finish takes it, or a change that needs the password proven (spec 4). */
export async function proveLogin(password: string, key: SetupKey) {
  const pre = await post<{ vk_epoch: number }>("/pre-login", { email: key.email });
  if (pre.vk_epoch > key.vkEpoch) {
    // the vault key was replaced elsewhere; with setup-key sync on, the new setup key is already here
    const { setupKey: synced } = (await chrome.storage.sync.get("setupKey")) as { setupKey?: SetupKey };
    if (!synced || synced.email !== key.email || synced.vkEpoch < pre.vk_epoch) throw new NeedsSetup();
    await chrome.storage.local.set({ setupKey: synced });
    key = synced;
  }

  await opaque.ready;
  const input = opaqueInput(fromBase64Url(key.accountSecret), password);
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password: input });
  const { login_id, ke2 } = await post<{ login_id: string; ke2: string }>("/login/start", { email: key.email, ke1: startLoginRequest });
  const done = opaque.client.finishLogin({
    clientLoginState,
    loginResponse: ke2,
    password: input,
    keyStretching: "memory-constrained",
  });
  if (!done) throw new WrongPassword();
  return { login_id, ke3: done.finishLoginRequest, exportKey: done.exportKey };
}

/** An OPAQUE login: a new session, not stored. Export uses it alone to check the master password. */
export async function login(password: string, key: SetupKey): Promise<Unlocked> {
  const done = await proveLogin(password, key);
  const s = await post<{ session_token: string; user_id: string; wrapped_vk: string }>("/login/finish", {
    login_id: done.login_id,
    ke3: done.ke3,
    ...(await thisDevice()),
  });
  const ek = fromBase64Url(done.exportKey);
  const kek = deriveKek(ek);
  try {
    const vk = unwrapVaultKey(kek, fromBase64Url(s.wrapped_vk), uuidToBytes(s.user_id));
    const u: Unlocked = { vk: toBase64Url(vk), token: s.session_token, userId: s.user_id, lastUsed: Date.now() };
    vk.fill(0);
    return u;
  } finally {
    ek.fill(0);
    kek.fill(0);
  }
}

export async function unlock(password: string, key: SetupKey): Promise<Unlocked> {
  const u = await login(password, key);
  await chrome.storage.session.set({ unlocked: u });
  await chrome.alarms.create("idle-check", { periodInMinutes: 1 });
  const { stayUnlocked } = await chrome.storage.local.get("stayUnlocked");
  if (stayUnlocked) await enrollStay(u).catch((e) => console.error("stay unlocked:", e)); // unlocked anyway
  return u;
}
