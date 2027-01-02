import assert from "node:assert/strict";
import { test } from "node:test";
import { alphabet, generatePassword } from "./generate.js";

const all = { length: 20, upper: true, digits: true, symbols: true, avoidSimilar: false };

test("uses only the chosen characters, at the chosen length", () => {
  const { password, bits } = generatePassword({ ...all, upper: false, symbols: false });
  assert.match(password, /^[a-z0-9]{20}$/);
  assert.equal(bits, Math.floor(20 * Math.log2(36)));
});

test("avoid look-alikes removes them", () => {
  assert.doesNotMatch(alphabet({ ...all, avoidSimilar: true }), /[l1IO0o]/);
});

test("every character of the alphabet turns up, roughly evenly", () => {
  const chars = alphabet(all);
  const counts = new Map<string, number>();
  for (let i = 0; i < 200; i++) for (const c of generatePassword({ ...all, length: 100 }).password) counts.set(c, (counts.get(c) ?? 0) + 1);
  assert.equal(counts.size, chars.length);
  const expected = 20_000 / chars.length; // about 260 each
  for (const n of counts.values()) assert.ok(n > expected * 0.7 && n < expected * 1.3, `count ${n} vs ${expected}`);
});

test("has one of each chosen kind, even at the shortest length", () => {
  for (let i = 0; i < 500; i++) {
    const { password } = generatePassword({ ...all, length: 8, avoidSimilar: i % 2 === 0 });
    for (const kind of [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/]) assert.match(password, kind);
  }
});
