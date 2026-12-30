// Unlock and lock, spec Section 4.2. The unlocked vault key lives in chrome.storage.session:
// memory only, gone when the browser closes, and shared by the popup and every extension tab.
import * as opaque from "@serenity-kit/opaque";
import { fromBase64Url, toBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import { opaqueInput } from "@password-manager/sdk/key";
import { deriveKek, unwrapVaultKey } from "@password-manager/sdk/wrap";
import { post } from "./api";
import type { SetupKey } from "./storage";

export interface Unlocked {
  vk: string; // base64url
  token: string;
  userId: string;
  lastUsed: number;
}

export class WrongPassword extends Error {}
/** The vault key was rotated on another device: this browser has to set up again (Section 4.3). */
export class NeedsSetup extends Error {}

// ponytail: idle lock checked when a page opens; a service-worker alarm can lock exactly on time later
/** Minutes without use before locking, changed in Settings; 0 locks only when Chrome closes. */
export const LOCK_AFTER_DEFAULT = 15;

export async function getUnlocked(): Promise<Unlocked | undefined> {
  const { unlocked } = await chrome.storage.session.get("unlocked");
  const u = unlocked as Unlocked | undefined;
  const { lockAfter } = await chrome.storage.local.get("lockAfter");
  const minutes = typeof lockAfter === "number" ? lockAfter : LOCK_AFTER_DEFAULT;
  if (u && minutes && Date.now() - u.lastUsed > minutes * 60_000) {
    await lock(u);
    return undefined;
  }
  return u;
}

export const touch = (u: Unlocked) => chrome.storage.session.set({ unlocked: { ...u, lastUsed: Date.now() } });

export async function unlock(password: string, key: SetupKey): Promise<Unlocked> {
  const pre = await post<{ vk_epoch: number }>("/pre-login", { email: key.email });
  if (pre.vk_epoch > key.vkEpoch) throw new NeedsSetup();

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

  const s = await post<{ session_token: string; user_id: string; wrapped_vk: string }>("/login/finish", {
    login_id,
    ke3: done.finishLoginRequest,
  });
  const ek = fromBase64Url(done.exportKey);
  const kek = deriveKek(ek);
  try {
    const vk = unwrapVaultKey(kek, fromBase64Url(s.wrapped_vk), uuidToBytes(s.user_id));
    const u: Unlocked = { vk: toBase64Url(vk), token: s.session_token, userId: s.user_id, lastUsed: Date.now() };
    vk.fill(0);
    await chrome.storage.session.set({ unlocked: u });
    return u;
  } finally {
    ek.fill(0);
    kek.fill(0);
  }
}

/** Forgets the key here and ends the session on the server. */
export async function lock(u?: Unlocked) {
  await chrome.storage.session.remove("unlocked");
  if (u) await post("/logout", {}, u.token).catch(() => {}); // offline or already expired: nothing to undo
}
