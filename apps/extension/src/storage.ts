// What a browser keeps between sessions (spec Section 4.1 step 4 and Section 4.3).

/** The setup key: lets this browser unlock with just the master password. */
export interface SetupKey {
  email: string;
  accountSecret: string; // base64url, 32 bytes
  vkEpoch: number;
  server?: string; // where the account lives; absent on keys made before self-hosting, meaning the default
}

/** This browser's setup key; if it has none, the one Chrome sync brought from another browser (Section 4.3 step 1). */
export async function getSetupKey(): Promise<SetupKey | undefined> {
  const { setupKey } = await chrome.storage.local.get("setupKey");
  if (setupKey) return setupKey as SetupKey;
  const synced = (await chrome.storage.sync.get("setupKey")).setupKey as SetupKey | undefined;
  if (synced) await chrome.storage.local.set({ setupKey: synced });
  return synced;
}

/** Saves locally, and in Chrome sync too unless the user turned that off. */
export async function saveSetupKey(key: SetupKey, sync: boolean) {
  await chrome.storage.local.set({ setupKey: key });
  if (sync) await chrome.storage.sync.set({ setupKey: key });
  else await chrome.storage.sync.remove("setupKey");
}
