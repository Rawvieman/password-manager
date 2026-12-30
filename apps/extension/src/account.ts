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
import { post } from "./api";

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

/** Steps 2 and 3: OPAQUE registration, then one request that creates the user. Returns account_secret. */
export async function register(email: string, password: string, vault: NewVault): Promise<Uint8Array> {
  await opaque.ready;
  const accountSecret = deriveAccountSecret(vault.vk);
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
  await post("/register/finish", {
    user_id: vault.userId,
    email,
    opaque_record: registrationRecord,
    wrapped_vk: toBase64Url(wrapVaultKey(kek, vault.vk, uuidToBytes(vault.userId))),
    recovery_hash: toBase64Url(recoveryHash(recoveryToken(vault.vk, 0))),
  });
  ek.fill(0);
  kek.fill(0);
  return accountSecret;
}
