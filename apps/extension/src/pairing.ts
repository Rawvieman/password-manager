// Device pairing, both ends (spec Section 4.3.1). The new browser (N) runs in the device tab; the
// signed-in one (O) answers from its popup. The server only relays.
import { fromBase64Url as b, toBase64Url as t } from "@password-manager/sdk/bytes";
import { commitMatches, newNonce, newPairing, openOnNewDevice, pairCode, sealForNewDevice } from "@password-manager/sdk/pair";
import { ApiError, call, post, serverUrl } from "./api";
import type { Unlocked } from "./lock";
import { getSetupKey } from "./storage";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---- N: the new browser ---------------------------------------------------------

export type NewDeviceUpdate = { step: "waiting" } | { step: "code"; code: string };

/** Asks the user's signed-in browser for account_secret. Resolves once it arrives; rejects with
 * "cancelled" (wrong code, Not me, or 10 minutes passed) or an ApiError (429: too many tries). */
export async function pairFromNewDevice(email: string, update: (u: NewDeviceUpdate) => void, signal: AbortSignal) {
  const n = newPairing();
  try {
    const { pair_id } = await post<{ pair_id: string }>("/pair/start", { email, commit: t(n.commit) });
    update({ step: "waiting" });
    let revealed = false;
    for (;;) {
      if (signal.aborted) throw new Error("stopped");
      const r = await fetch(`${await serverUrl()}/pair/${pair_id}`, { signal }).catch((e) => {
        if (signal.aborted) throw new Error("stopped");
        throw e;
      });
      if (r.status === 404) throw new Error("cancelled");
      if (!r.ok) throw new ApiError(r.status);
      const p = (await r.json()) as { n_o: string | null; ct: string | null; box: string | null };
      if (p.ct && p.box && p.n_o) return openOnNewDevice(n.sk, b(p.ct), b(p.box), n.commit, b(p.n_o), pair_id);
      if (p.n_o && !revealed) {
        // only now, after O has picked its nonce, does N show its key and nonce
        await post(`/pair/${pair_id}/reveal`, { pk: t(n.pk), n_n: t(n.nN) });
        revealed = true;
        update({ step: "code", code: pairCode(n.pk, n.nN, b(p.n_o)) });
      }
      await sleep(1500);
    }
  } finally {
    n.sk.fill(0);
  }
}

// ---- O: the signed-in browser ---------------------------------------------------

interface Pending {
  pair_id: string;
  commit: string;
  n_o: string | null;
  pk: string | null;
  n_n: string | null;
}

export type Request =
  | { kind: "code"; pairId: string; check: (typed: string) => Promise<boolean>; cancel: () => Promise<void> }
  | { kind: "mismatch" };

/** A pairing waiting for this user, once the new browser has revealed its key; undefined if none. */
export async function pendingRequest(u: Unlocked): Promise<Request | undefined> {
  let p = await call<Pending | null>("GET", "/pair/pending", undefined, u.token);
  if (!p) return undefined;
  const id = p.pair_id;
  const cancel = () => post(`/pair/${id}/cancel`, {}, u.token).catch(() => {});
  const slot = `pair:${id}`;
  // the nonce has to outlive the popup, which closes whenever it loses focus
  let nO = ((await chrome.storage.session.get(slot))[slot] as string | undefined) ?? undefined;
  if (!p.n_o) {
    nO = t(newNonce());
    await chrome.storage.session.set({ [slot]: nO });
    await post(`/pair/${id}/nonce`, { n_o: nO }, u.token);
  } else if (!nO) {
    // ponytail: another browser of this user sent the nonce, or this one forgot it; one pairing, one answerer
    return undefined;
  }
  // N reveals within a couple of seconds of seeing the nonce
  for (let i = 0; i < 20 && !p?.pk; i++) {
    await sleep(1000);
    p = await call<Pending | null>("GET", "/pair/pending", undefined, u.token);
    if (!p || p.pair_id !== id) return undefined;
  }
  if (!p?.pk || !p.n_n) return undefined;
  const pk = b(p.pk), nN = b(p.n_n), commit = b(p.commit), nonce = b(nO!);
  if (!commitMatches(commit, pk, nN)) {
    await cancel();
    return { kind: "mismatch" };
  }
  const code = pairCode(pk, nN, nonce);
  return {
    kind: "code",
    pairId: id,
    cancel: async () => {
      await cancel();
      await chrome.storage.session.remove(slot);
    },
    // one try: a wrong code cancels the pairing
    check: async (typed) => {
      await chrome.storage.session.remove(slot);
      if (typed !== code) {
        await cancel();
        return false;
      }
      const key = await getSetupKey();
      if (!key) throw new Error("no setup key on this browser");
      const secret = b(key.accountSecret);
      const { ct, box } = sealForNewDevice(pk, commit, nonce, id, secret, key.vkEpoch);
      secret.fill(0);
      await post(`/pair/${id}/deliver`, { ct: t(ct), box: t(box) }, u.token);
      return true;
    },
  };
}
