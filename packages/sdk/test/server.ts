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
import { decryptItem, encryptItem } from "../src/item.js";
import { pushItem } from "../src/sync.js";
import { commitMatches, newNonce, newPairing, openOnNewDevice, pairCode, sealForNewDevice } from "../src/pair.js";

const API = process.env.API ?? "http://127.0.0.1:3000";

const post = (path: string, body: unknown) =>
  fetch(`${API}${path}`, {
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
const deviceA = { device_id: crypto.randomUUID(), device_name: "Test browser A" };
const fin = await post("/login/finish", {
  login_id: ok.login_id,
  ke3: ok.done.finishLoginRequest,
  ...deviceA,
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

// items: push, pull, conflicts, delete
const token = session.session_token;
const call = (method: string, path: string, body?: unknown) =>
  fetch(`${API}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body ? { "content-type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
const itemId = crypto.randomUUID();
const ref = (version: number) => ({
  userId: uuidBytes(userId),
  itemId: uuidBytes(itemId),
  version,
});
const push = (version: number, secret: string, deleted = false) =>
  call("PUT", `/items/${itemId}`, {
    version,
    deleted,
    blob: toBase64Url(
      encryptItem(vk, ref(version), {
        name: "Bank",
        username: "alice",
        password: secret,
        urls: ["https://bank.example"],
        notes: "",
        updated_at: Date.now(),
      }),
    ),
  });
type Pulled = {
  item_id: string;
  version: number;
  blob: string;
  deleted: boolean;
  server_seq: number;
};
const pull = async (since = 0) =>
  (await (await call("GET", `/items?since=${since}`)).json()) as Pulled[];

assert.equal((await push(1, "one")).status, 204, "new item");
const [first] = await pull();
assert.equal(
  decryptItem(vk, ref(1), fromBase64Url(first.blob)).password,
  "one",
);

const stale = await push(1, "stale");
assert.equal(stale.status, 409, "same version twice");
assert.equal((await stale.json()).version, 1);
assert.equal((await push(3, "skip")).status, 409, "skipped version");
assert.equal((await push(2, "two")).status, 204);

const changed = await pull(first.server_seq);
assert.deepEqual(
  changed.map((i) => i.version),
  [2],
  "pull returns only newer writes",
);

assert.equal((await push(3, "two", true)).status, 204, "delete");
const [tombstone] = await pull(changed[0].server_seq);
assert.equal(tombstone.deleted, true);
assert.equal(
  decryptItem(vk, ref(3), fromBase64Url(tombstone.blob)).password,
  "two",
  "blob kept for trash",
);

const pushes = await Promise.all(
  Array.from({ length: 8 }, (_, i) => push(4, `race ${i}`)),
);
assert.equal(
  pushes.filter((r) => r.status === 204).length,
  1,
  "one concurrent push wins",
);

assert.equal(
  (await fetch(`${API}/items`)).status,
  401,
  "pull needs a session",
);

// conflict: two devices edit the same item, the later edit wins, nothing is lost
const shared = crypto.randomUUID();
const entry = (password: string, updated_at: number) => ({
  name: "Mail",
  username: "alice",
  password,
  urls: [],
  notes: "",
  updated_at,
});
const uid = uuidBytes(userId);
const a1 = await pushItem(call, vk, uid, shared, entry("a1", 1000), 0);
assert.deepEqual([a1.version, a1.lost], [1, undefined], "first write");

// device B never saw v1 and edited later: it wins, and A's edit is the "previous value"
const b = await pushItem(call, vk, uid, shared, entry("b", 2000), 0);
assert.equal(b.version, 2, "B pushed after the conflict");
assert.equal(b.lost?.password, "a1");

// device A edits from v1 with an older timestamp: B's copy stays, A's is returned as lost
const a2 = await pushItem(call, vk, uid, shared, entry("a2", 1500), 1);
assert.deepEqual(
  [a2.version, a2.kept.password, a2.lost?.password],
  [2, "b", "a2"],
);

const [stored] = (await pull()).filter((i) => i.item_id === shared);
assert.equal(
  decryptItem(
    vk,
    { userId: uid, itemId: uuidBytes(shared), version: 2 },
    fromBase64Url(stored.blob),
  ).password,
  "b",
  "server holds the winner",
);

// a login_id works once
const replay = await post("/login/finish", {
  login_id: ok.login_id,
  ke3: ok.done.finishLoginRequest,
  ...deviceA,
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
  ...deviceA,
});
assert.equal(forgedRes.status, 401, "forged KE3");

// signed-in devices (spec Section 4.4.2): B signs in, A lists both and signs B out
{
  const b = await login(email, password);
  const long = await post("/login/finish", { login_id: b.login_id, ke3: b.done!.finishLoginRequest, device_id: crypto.randomUUID(), device_name: "x".repeat(65) });
  assert.equal(long.status, 422, "device name over 64 characters");
  const b2 = await login(email, password);
  const deviceB = { device_id: crypto.randomUUID(), device_name: "Test phone B" };
  const finB = await post("/login/finish", { login_id: b2.login_id, ke3: b2.done!.finishLoginRequest, ...deviceB });
  assert.equal(finB.status, 200);
  const tokenB = (await finB.json()).session_token;
  const list = await (await call("GET", "/devices")).json();
  assert.deepEqual(
    list.map((d: { device_id: string; name: string; current: boolean }) => [d.device_id, d.name, d.current]).sort(),
    [[deviceA.device_id, deviceA.device_name, true], [deviceB.device_id, deviceB.device_name, false]].sort(),
  );
  assert.ok(list.every((d: { last_used: number }) => Math.abs(d.last_used - Date.now() / 1000) < 60), "last used just now");
  assert.equal((await call("DELETE", `/devices/${deviceB.device_id}`)).status, 204);
  const asB = await fetch(`${API}/devices`, { headers: { authorization: `Bearer ${tokenB}` } });
  assert.equal(asB.status, 401, "B's session ended");
  assert.equal((await call("DELETE", `/devices/${deviceB.device_id}`)).status, 404, "already signed out");
  assert.equal((await (await call("GET", "/devices")).json()).length, 1);
}

// device pairing: N is a new browser, O is signed in (spec Section 4.3.1)
{
  const b = fromBase64Url;
  const accountSecret = deriveAccountSecret(vk);
  const pollPair = async (id: string) => {
    const r = await fetch(`${API}/pair/${id}`);
    return r.status === 200 ? r.json() : r.status;
  };
  const n = newPairing();
  const started = await post("/pair/start", { email, commit: toBase64Url(n.commit) });
  assert.equal(started.status, 200);
  const { pair_id } = await started.json();
  const nobody = await post("/pair/start", { email: `nobody-${crypto.randomUUID()}@example.com`, commit: toBase64Url(n.commit) });
  assert.equal(nobody.status, 200, "an unknown email looks the same");
  assert.deepEqual(await pollPair(pair_id), { n_o: null, ct: null, box: null });
  const asked = await (await call("GET", "/pair/pending")).json();
  assert.equal(asked.pair_id, pair_id);
  assert.equal(asked.pk, null, "O sees only the commitment at first");
  const reveal = () => post(`/pair/${pair_id}/reveal`, { pk: toBase64Url(n.pk), n_n: toBase64Url(n.nN) });
  assert.equal((await reveal()).status, 409, "N can't reveal before O's nonce");
  const nO = newNonce();
  assert.equal((await call("POST", `/pair/${pair_id}/nonce`, { n_o: toBase64Url(nO) })).status, 204);
  assert.equal((await call("POST", `/pair/${pair_id}/nonce`, { n_o: toBase64Url(newNonce()) })).status, 409, "one nonce only");
  const atN = await pollPair(pair_id);
  assert.equal((await reveal()).status, 204);
  assert.equal((await reveal()).status, 409, "one reveal only");
  const atO = await (await call("GET", "/pair/pending")).json();
  assert.ok(commitMatches(b(atO.commit), b(atO.pk), b(atO.n_n)));
  assert.equal(pairCode(b(atO.pk), b(atO.n_n), nO), pairCode(n.pk, n.nN, b(atN.n_o)), "both show the same code");
  const sealed = sealForNewDevice(b(atO.pk), b(atO.commit), nO, pair_id, accountSecret, 0);
  assert.equal((await call("POST", `/pair/${pair_id}/deliver`, { ct: toBase64Url(sealed.ct), box: toBase64Url(sealed.box) })).status, 204);
  const got = await pollPair(pair_id);
  assert.deepEqual(openOnNewDevice(n.sk, b(got.ct), b(got.box), n.commit, b(got.n_o), pair_id), { accountSecret, vkEpoch: 0 });
  assert.equal(await pollPair(pair_id), 404, "deleted once delivered");
  // a wrong code: O cancels, and N's next poll says so
  const n2 = newPairing();
  const { pair_id: id2 } = await (await post("/pair/start", { email, commit: toBase64Url(n2.commit) })).json();
  assert.equal((await call("POST", `/pair/${id2}/cancel`)).status, 204);
  assert.equal(await pollPair(id2), 404, "cancelled");
  // 5 starts per email per hour; two used above
  for (let i = 0; i < 3; i++) assert.equal((await post("/pair/start", { email, commit: toBase64Url(n2.commit) })).status, 200);
  const tooMany = await post("/pair/start", { email, commit: toBase64Url(n2.commit) });
  assert.equal(tooMany.status, 429, "sixth start in an hour");
  assert.ok(Number(tooMany.headers.get("retry-after")) > 3500);
}

const postAuth = (path: string, token: string) =>
  fetch(`${API}${path}`, {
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
  "ok: register, login, unwrap vk; replay, wrong password, unknown email, forgery rejected; devices; pairing",
);
