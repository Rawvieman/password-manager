import assert from "node:assert/strict";
import { test } from "node:test";
import { checkHealth, YEAR } from "./health.js";

const now = Date.now();
const item = (name: string, password: string, age = 0) => ({ name, username: `${name}@example.com`, password, updated_at: now - age });

test("reused, weak and old passwords", () => {
  const a = item("github", "Tq7#vLm9!xR2pZ$w4Kb8"), b = item("gitlab", "Tq7#vLm9!xR2pZ$w4Kb8");
  const c = item("bank", "P@ssw0rd123!"), d = item("mail", "bank2024"), e = item("old", "j4G!uq9Wz#2LmR8xv%Tc", 2 * YEAR), f = item("fine", "Hn3$pX9!wq7Lz#Rb5Ve2");
  const h = checkHealth([a, b, c, d, e, f], now);
  assert.deepEqual(h.reused, [[a, b]]);
  assert.deepEqual(h.weak, [c, d]); // a common password with substitutions, and a word plus a year
  assert.deepEqual(h.old, [e]);
});

test("the username counts as a known word", () => {
  const i = { name: "Plover", username: "aliceplover", password: "aliceplover2024", updated_at: now };
  assert.equal(checkHealth([i], now).weak.length, 1);
});

test("an item without a password is neither weak nor reused", () => {
  const h = checkHealth([item("a", ""), item("b", "")], now);
  assert.equal(h.weak.length + h.reused.length, 0);
});
