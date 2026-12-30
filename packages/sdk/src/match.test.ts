import assert from "node:assert/strict";
import { test } from "node:test";
import { bestMatch, matchLevel } from "./match.js";

test("same site matches, other sites and schemes don't", () => {
  assert.equal(matchLevel("https://github.com", "https://github.com"), 2);
  assert.equal(matchLevel("https://accounts.example.com", "https://www.example.com"), 1);
  assert.equal(matchLevel("https://example.co.uk", "https://login.example.co.uk"), 1);
  assert.equal(matchLevel("https://example.co.uk", "https://other.co.uk"), 0); // co.uk is a public suffix
  assert.equal(matchLevel("https://alice.github.io", "https://bob.github.io"), 0); // so is github.io
  assert.equal(matchLevel("https://example.com.evil.test", "https://example.com"), 0);
  assert.equal(matchLevel("http://example.com", "https://example.com"), 0);
  assert.equal(matchLevel("https://example.com", "http://example.com"), 0);
  assert.equal(matchLevel("http://127.0.0.1:5603", "http://127.0.0.1:5603"), 2);
  assert.equal(matchLevel("http://127.0.0.1:5603", "http://127.0.0.1:5604"), 0); // no domain: exact only
  assert.equal(matchLevel("http://localhost:3000", "http://localhost:4000"), 0);
  assert.equal(matchLevel("github.com", "https://github.com"), 2); // a bare name means https
  assert.equal(bestMatch(["https://a.example", "https://login.github.com"], "https://github.com"), 1);
  assert.equal(bestMatch([], "https://github.com"), 0);
});
