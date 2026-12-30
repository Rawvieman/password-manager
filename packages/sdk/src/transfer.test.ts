import assert from "node:assert/strict";
import { test } from "node:test";
import type { Item } from "./item.js";
import { parseExport, toCsv, toJson } from "./transfer.js";

const items: Item[] = [
  { name: "Plain", urls: ["https://github.com"], username: "alice", password: "p1", notes: "", updated_at: 0 },
  { name: 'Quote "and" comma, ok', urls: ["http://127.0.0.1:5603"], username: "bob", password: 'a,"b"\nc', notes: "line one\nline two", updated_at: 0 },
  { name: "Router", urls: [], username: "admin", password: "x", notes: "", updated_at: 0 },
];

test("our CSV and JSON exports read back the same", () => {
  for (const [name, text] of [["v.csv", toCsv(items)], ["v.json", toJson(items)]]) {
    const back = parseExport(name, text);
    assert.deepEqual(back.map((l) => [l.name, l.url, l.username, l.password]), items.map((i) => [i.name, i.urls[0] ?? "", i.username, i.password]), name);
  }
  assert.equal(parseExport("v.json", toJson(items))[1].notes, "line one\nline two");
});

test("other managers' columns and Bitwarden's JSON", () => {
  const lastpass = "url,username,password,extra,name\r\nwww.example.com/login,al,pw,,\r\n";
  assert.deepEqual(parseExport("lp.csv", lastpass)[0], { name: "example.com", url: "https://www.example.com", username: "al", password: "pw", notes: "" });
  const bitwarden = JSON.stringify({ items: [{ name: "GH", notes: null, login: { username: "u", password: "p", uris: [{ uri: "https://github.com/login" }] } }] });
  assert.deepEqual(parseExport("bw.json", bitwarden)[0], { name: "GH", url: "https://github.com", username: "u", password: "p", notes: "" });
  assert.throws(() => parseExport("x.json", "{nope"));
});

test("Proton Pass's data.json: logins only, not its trash", () => {
  const login = (name: string, content: object, state = 1) => ({ state, data: { type: "login", metadata: { name, note: "n" }, content: { password: "p", urls: ["https://a.example/x"], ...content } } });
  const proton = JSON.stringify({
    version: "1.21.2",
    encrypted: false,
    vaults: {
      s1: { name: "Personal", items: [login("New", { itemEmail: "e@x", itemUsername: "" }), login("Old", { username: "olduser" }), { state: 1, data: { type: "note", metadata: { name: "N" }, content: {} } }] },
      s2: { name: "Work", items: [login("Both", { itemEmail: "e@x", itemUsername: "handle" }), login("Binned", { username: "x" }, 2)] },
    },
  });
  assert.deepEqual(
    parseExport("data.json", proton).map((l) => [l.name, l.username, l.url, l.notes]),
    [["New", "e@x", "https://a.example", "n"], ["Old", "olduser", "https://a.example", "n"], ["Both", "handle", "https://a.example", "n"]],
  );
});
