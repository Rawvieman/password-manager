import { hexToBytes } from "@noble/hashes/utils.js";
import * as opaque from "@serenity-kit/opaque";
import assert from "node:assert/strict";
import {
  deriveAccountSecret,
  generateVaultKey,
  opaqueInput,
  recoveryHash,
  recoveryToken,
} from "../src/key.js";
import { fromBase64Url, toBase64Url } from "../src/bytes.js";
import { deriveKek, wrapVaultKey, unwrapVaultKey } from "../src/wrap.js";

const post = (path: string, body: unknown) =>
  fetch(`http://127.0.0.1:3000${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

const uuidBytes = (id: string) => hexToBytes(id.replaceAll("-", ""));
await opaque.ready;

const email = `alice-${crypto.randomUUID()}@example.com`;
const userId = crypto.randomUUID();
const vk = generateVaultKey();
const password = opaqueInput(
  deriveAccountSecret(vk),
  "correct horse battery staple",
);

const { clientRegistrationState, registrationRequest } =
  opaque.client.startRegistration({ password });
const res = await post("/register/start", {
  email,
  registration_request: registrationRequest,
});
assert.equal(res.status, 200);
const { registration_response } = await res.json();

const { registrationRecord, exportKey } = opaque.client.finishRegistration({
  clientRegistrationState,
  registrationResponse: registration_response,
  password,
  keyStretching: "memory-constrained",
});

assert.equal(
  (await post("/register/start", { email, registration_request: "AAAA" }))
    .status,
  422,
);

const finish = {
  user_id: userId,
  email,
  opaque_record: registrationRecord,
  wrapped_vk: toBase64Url(
    wrapVaultKey(deriveKek(fromBase64Url(exportKey)), vk, uuidBytes(userId)),
  ),
  recovery_hash: toBase64Url(recoveryHash(recoveryToken(vk, 0))),
};
assert.equal((await post("/register/finish", finish)).status, 201);

const again = (changes: object) =>
  post("/register/finish", { ...finish, ...changes });
assert.equal(
  (await again({ user_id: crypto.randomUUID() })).status,
  409,
  "same email",
);
assert.equal(
  (await again({ user_id: crypto.randomUUID(), email: email.toUpperCase() }))
    .status,
  409,
  "same email, other case",
);
assert.equal(
  (await again({ email: `bob-${userId}@example.com` })).status,
  409,
  "same user_id",
);
assert.equal(
  (await again({ wrapped_vk: "AAAA" })).status,
  422,
  "short wrapped_vk",
);
assert.equal((await again({ user_id: "nope" })).status, 422, "bad uuid");

const pre = await post("/pre-login", { email });
assert.deepEqual(await pre.json(), { vk_epoch: 0, recovery_epoch: 0 });

const login = async (email: string, password: string) => {
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({
    password,
  });
  const res = await post("/login/start", { email, ke1: startLoginRequest });
  assert.equal(res.status, 200);
  const { login_id, ke2 } = await res.json();
  const done = opaque.client.finishLogin({
    clientLoginState,
    loginResponse: ke2,
    password,
    keyStretching: "memory-constrained",
  });
  return { login_id, done };
};

// right password: a session, and the returned wrapped_vk unwraps to our vk
const ok = await login(email, password);
assert.ok(ok.done, "client rejected the right password");
const fin = await post("/login/finish", {
  login_id: ok.login_id,
  ke3: ok.done.finishLoginRequest,
});
assert.equal(fin.status, 200);
const session = await fin.json();
assert.equal(session.user_id, userId);
assert.equal(session.vk_epoch, 0);
assert.equal(fromBase64Url(session.session_token).length, 32);
const kek = deriveKek(fromBase64Url(ok.done.exportKey));
assert.deepEqual(
  unwrapVaultKey(
    kek,
    fromBase64Url(session.wrapped_vk),
    uuidBytes(session.user_id),
  ),
  vk,
);

// a login_id works once
const replay = await post("/login/finish", {
  login_id: ok.login_id,
  ke3: ok.done.finishLoginRequest,
});
assert.equal(replay.status, 401, "replayed login_id");

// wrong password: the client notices after KE2 and never sends KE3
const wrong = await login(email, opaqueInput(deriveAccountSecret(vk), "wrong"));
assert.equal(wrong.done, undefined, "wrong password");

// unknown email: login/start answers normally, and the client fails the same way
const nobody = await login(
  `nobody-${crypto.randomUUID()}@example.com`,
  password,
);
assert.equal(nobody.done, undefined, "unknown email");

// forged KE3
const forged = await login(email, password);
const forgedRes = await post("/login/finish", {
  login_id: forged.login_id,
  ke3: toBase64Url(new Uint8Array(64)),
});
assert.equal(forgedRes.status, 401, "forged KE3");

const postAuth = (path: string, token: string) =>
  fetch(`http://127.0.0.1:3000${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}` },
  });

assert.equal((await post("/logout", {})).status, 401, "logout without a token");
assert.equal(
  (await postAuth("/logout", "!!!")).status,
  401,
  "token that isn't base64",
);
const randomToken = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
assert.equal(
  (await postAuth("/logout", randomToken)).status,
  401,
  "unknown token",
);
assert.equal(
  (await postAuth("/logout", session.session_token)).status,
  204,
  "logout",
);
assert.equal(
  (await postAuth("/logout", session.session_token)).status,
  401,
  "token revoked",
);

// throttling: unregistered emails count too, so a fresh one is enough
const target = `throttled-${crypto.randomUUID()}@example.com`;
const ke1 = () => opaque.client.startLogin({ password: "x" }).startLoginRequest;
const attempt = () => post("/login/start", { email: target, ke1: ke1() });
const raceEmail = `race-${crypto.randomUUID()}@example.com`;
const raced = await Promise.all(
  Array.from({ length: 12 }, () =>
    post("/login/start", { email: raceEmail, ke1: ke1() }),
  ),
);
assert.equal(
  raced.filter((r) => r.status === 200).length,
  10,
  "concurrent attempts",
);
for (let i = 0; i < 10; i++)
  assert.equal((await attempt()).status, 200, `free attempt ${i + 1}`);
const limited = await attempt();
assert.equal(limited.status, 429, "11th attempt");
assert.equal(limited.headers.get("retry-after"), "1");
await new Promise((resolve) => setTimeout(resolve, 1100));
assert.equal((await attempt()).status, 200, "after waiting");
const againAgain = await attempt();
assert.equal(againAgain.status, 429);
assert.equal(againAgain.headers.get("retry-after"), "2", "delay doubled");

console.log(
  "ok: register, login, unwrap vk; replay, wrong password, unknown email, forgery rejected",
);
