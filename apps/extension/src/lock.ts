// The unlocked session in chrome.storage.session: checking, touching and locking it.
import { post } from "./api";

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
  const { lockAfter } = await chrome.storage.local.get("lockAfter");
  const minutes = typeof lockAfter === "number" ? lockAfter : LOCK_AFTER_DEFAULT;
  if (u && minutes && Date.now() - u.lastUsed > minutes * 60_000) {
    await lock(u);
    return undefined;
  }
  return u;
}

export const touch = (u: Unlocked) => chrome.storage.session.set({ unlocked: { ...u, lastUsed: Date.now() } });

/** Forgets the key here and ends the session on the server. */
export async function lock(u?: Unlocked) {
  await chrome.storage.session.remove("unlocked");
  await chrome.alarms.clear("idle-check");
  if (u) await post("/logout", {}, u.token).catch(() => {}); // offline or already expired: nothing to undo
}
