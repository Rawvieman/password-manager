// The unlocked session in chrome.storage.session: checking, touching and locking it, and
// "Stay unlocked on this device", which brings it back after Chrome restarts (spec Section 4.4.1).
import { fromBase64Url, toBase64Url, uuidToBytes } from "@password-manager/sdk/bytes";
import { unwrapForDevice, wrapForDevice } from "@password-manager/sdk/wrap";
import { ApiError, post } from "./api";

export interface Unlocked {
  vk: string; // base64url
  token: string;
  userId: string;
  lastUsed: number;
}

// Checked when a page opens, and every minute by the service worker's "idle-check" alarm while unlocked.
/** Minutes without use before locking, changed in Settings; 0 locks only when Chrome closes. */
export const LOCK_AFTER_DEFAULT = 15;

export async function getUnlocked(): Promise<Unlocked | undefined> {
  const { unlocked } = await chrome.storage.session.get("unlocked");
  const u = unlocked as Unlocked | undefined;
  if (!u) return restore();
  const { lockAfter, stayUnlocked } = await chrome.storage.local.get(["lockAfter", "stayUnlocked"]);
  const minutes = typeof lockAfter === "number" ? lockAfter : LOCK_AFTER_DEFAULT;
  // staying unlocked means not locking when idle either, like Proton Pass without a PIN
  if (!stayUnlocked && minutes && Date.now() - u.lastUsed > minutes * 60_000) {
    await lock(u);
    return undefined;
  }
  return u;
}

// ---- stay unlocked on this device --------------------------------------------
// The browser keeps vk encrypted under a random key; the server keeps that key, found by a random
// device token. Neither half opens the vault alone, and there's no password-derived blob on disk.

interface Stay {
  token: string;
  wrapped: string;
  userId: string;
}

let restoring: Promise<Unlocked | undefined> | undefined;
/** After a restart: asks the server for this browser's key and unlocks without the password. */
const restore = () => (restoring ??= restoreOnce().finally(() => (restoring = undefined)));

async function restoreOnce(): Promise<Unlocked | undefined> {
  const { stay } = (await chrome.storage.local.get("stay")) as { stay?: Stay };
  if (!stay) return undefined;
  try {
    const r = await post<{ key: string; session_token: string; user_id: string }>("/device-keys/open", { token: stay.token });
    if (r.user_id !== stay.userId) throw new Error("device key is for another account");
    const key = fromBase64Url(r.key);
    const vk = unwrapForDevice(key, fromBase64Url(stay.wrapped), uuidToBytes(stay.userId));
    const u: Unlocked = { vk: toBase64Url(vk), token: r.session_token, userId: stay.userId, lastUsed: Date.now() };
    key.fill(0);
    vk.fill(0);
    await chrome.storage.session.set({ unlocked: u });
    return u;
  } catch (e) {
    // revoked, unused for 30 days, or doesn't open: the password it is. Offline: try again next time.
    if (!(e instanceof TypeError)) await chrome.storage.local.remove("stay");
    if (!(e instanceof ApiError || e instanceof TypeError)) console.error(e);
    return undefined;
  }
}

/** Saves this browser's half and the server's half. Called on unlock while the setting is on. */
export async function enrollStay(u: Unlocked) {
  await forgetStay();
  const key = crypto.getRandomValues(new Uint8Array(32));
  const token = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const vk = fromBase64Url(u.vk);
  const wrapped = toBase64Url(wrapForDevice(key, vk, uuidToBytes(u.userId)));
  await post("/device-keys", { token, key: toBase64Url(key) }, u.token);
  key.fill(0);
  vk.fill(0);
  await chrome.storage.local.set({ stay: { token, wrapped, userId: u.userId } satisfies Stay });
}

/** Deletes both halves: after this, unlocking here needs the password again. */
export async function forgetStay() {
  const { stay } = (await chrome.storage.local.get("stay")) as { stay?: Stay };
  if (!stay) return;
  await chrome.storage.local.remove("stay");
  await post("/device-keys/forget", { token: stay.token }).catch(() => {}); // offline: the browser's half is gone anyway
}

/** Sign out: locks, then forgets the account on this browser (and in Chrome sync, or it would come straight back). */
export async function signOut() {
  await lock(await getUnlocked());
  const local = await chrome.storage.local.get(null);
  await chrome.storage.local.remove(["setupKey", "stay", "stayUnlocked", "deviceId", ...Object.keys(local).filter((k) => /^(cache|previous):/.test(k))]);
  await chrome.storage.sync.remove("setupKey");
  await chrome.storage.session.clear(); // save offers and pairings
}

export const touch = (u: Unlocked) => chrome.storage.session.set({ unlocked: { ...u, lastUsed: Date.now() } });

/** Forgets the key here and ends the session on the server. */
export async function lock(u?: Unlocked) {
  await forgetStay(); // Lock means the password next time, even with "Stay unlocked" on
  await chrome.storage.session.remove("unlocked");
  await chrome.alarms.clear("idle-check");
  await chrome.action.setBadgeText({ text: "" }); // a waiting device can't be approved while locked
  if (u) await post("/logout", {}, u.token).catch(() => {}); // offline or already expired: nothing to undo
}
