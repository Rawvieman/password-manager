import * as opaque from "@serenity-kit/opaque";
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";

const rust = (...args: string[]) =>
  execFileSync(
    "cargo",
    ["run", "-q", "-p", "server", "--bin", "opaque-spike", "--", ...args],
    { encoding: "utf8" },
  ).trim();

await opaque.ready;

const user = "alice@example.com";
const password = "correct horse battery staple";
const serverSetup = rust("setup");

const { clientRegistrationState, registrationRequest } =
  opaque.client.startRegistration({ password });

const registrationResponse = rust(
  "register-start",
  serverSetup,
  user,
  registrationRequest,
);

const { registrationRecord, exportKey } = opaque.client.finishRegistration({
  clientRegistrationState,
  registrationResponse,
  password,
  keyStretching: "memory-constrained",
});

const record = rust("register-finish", registrationRecord);

const login = opaque.client.startLogin({ password });
const [loginResponse, serverLoginState] = rust(
  "login-start",
  serverSetup,
  user,
  record,
  login.startLoginRequest,
).split("\n");

const loginDone = opaque.client.finishLogin({
  clientLoginState: login.clientLoginState,
  loginResponse,
  password,
  keyStretching: "memory-constrained",
});

assert.ok(loginDone, "client rejected the correct password");

const serverSessionKey = rust(
  "login-finish",
  serverLoginState,
  loginDone.finishLoginRequest,
);

assert.equal(serverSessionKey, loginDone.sessionKey, "session keys differ");
assert.equal(
  loginDone.exportKey,
  exportKey,
  "export key changed between registration and login",
);

const bad = opaque.client.startLogin({ password: "wrong password" });
const [badResponse] = rust(
  "login-start",
  serverSetup,
  user,
  record,
  bad.startLoginRequest,
).split("\n");
const badDone = opaque.client.finishLogin({
  clientLoginState: bad.clientLoginState,
  loginResponse: badResponse,
  password: "wrong password",
  keyStretching: "memory-constrained",
});

assert.equal(badDone, undefined, "wrong password was accepted");
console.log("ok: register, login, same export key, wrong password rejected");
