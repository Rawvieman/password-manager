import * as opaque from "@serenity-kit/opaque";
import assert from "node:assert/strict";

const post = (path: string, body: unknown) =>
  fetch(`http://127.0.0.1:3000${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

await opaque.ready;
const email = "alice@example.com";
const password = "correct horse battery staple";

const { clientRegistrationState, registrationRequest } =
  opaque.client.startRegistration({ password });
const res = await post("/register/start", {
  email,
  registration_request: registrationRequest,
});
assert.equal(res.status, 200);
const { registration_response } = await res.json();

const { registrationRecord } = opaque.client.finishRegistration({
  clientRegistrationState,
  registrationResponse: registration_response,
  password,
  keyStretching: "memory-constrained",
});
assert.ok(registrationRecord);

const bad = await post("/register/start", {
  email,
  registration_request: "AAAA",
});
assert.equal(bad.status, 422);

console.log("ok: register/start accepted by the client, garbage rejected");
