// Reading other password managers' export files, and writing our own. Plain text in, plain text out:
// the extension decrypts or encrypts around these (OpenPGP for the encrypted format).
import type { Item } from "./item.js";

/** A login as an export file holds it, before it becomes an Item. */
export interface Login {
  name: string;
  url: string; // an exact origin, or "" when the file's address isn't a web address
  username: string;
  password: string;
  notes: string;
}

/** RFC 4180: quoted fields, "" escapes, new lines inside quotes. */
export function parseCsv(text: string): string[][] {
  const rows = [[""]];
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const row = rows[rows.length - 1];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') (row[row.length - 1] += '"'), i++;
      else if (c === '"') quoted = false;
      else row[row.length - 1] += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") row.push("");
    else if (c === "\n") rows.push([""]);
    else if (c !== "\r") row[row.length - 1] += c;
  }
  return rows.filter((r) => r.some((f) => f.trim()));
}

// Column names in Chrome, Bitwarden, 1Password, Proton Pass, LastPass and Firefox exports.
const COLUMNS = {
  name: ["name", "title", "login_name"],
  url: ["url", "login_uri", "website", "urls", "login_url", "hostname"],
  username: ["username", "login_username", "user", "email", "login"],
  password: ["password", "login_password"],
  notes: ["note", "notes", "extra", "comments"],
};

export function originOf(url: string) {
  if (!url) return "";
  try {
    const origin = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`).origin;
    return origin === "null" ? "" : origin;
  } catch {
    return "";
  }
}

function fromRecords(records: Record<string, unknown>[]): Login[] {
  return records.map((r) => {
    const get = (k: keyof typeof COLUMNS) => {
      const key = Object.keys(r).find((h) => COLUMNS[k].includes(h.trim().toLowerCase()));
      return key ? String(r[key] ?? "").trim() : "";
    };
    const url = originOf(get("url").split(/[\s,]/)[0]);
    const host = url ? new URL(url).hostname.replace(/^www\./, "") : "";
    return { name: get("name") || host || get("username"), url, username: get("username"), password: get("password"), notes: get("notes") };
  });
}

/** Any of the supported exports. Throws on a file that isn't CSV or JSON. */
export function parseExport(name: string, text: string): Login[] {
  if (/\.json$/i.test(name) || /^\s*[[{]/.test(text)) {
    const data = JSON.parse(text);
    if (data?.vaults) return fromProton(data.vaults);
    // Bitwarden's JSON nests the login; our own and plain arrays of rows are flat
    const list: Record<string, any>[] = Array.isArray(data) ? data : (data.items ?? []);
    return fromRecords(
      list.map((i) => (i.login ? { name: i.name, notes: i.notes, username: i.login.username, password: i.login.password, url: i.login.uris?.[0]?.uri } : i)),
    );
  }
  const [head = [], ...rows] = parseCsv(text);
  return fromRecords(rows.map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""]))));
}

/**
 * Proton Pass's data.json, also what its encrypted data.pgp holds: vaults of items, each with a type.
 * Only logins come across, and not ones in Proton's trash (state 2).
 */
function fromProton(vaults: Record<string, { items?: Record<string, any>[] }>): Login[] {
  const logins = Object.values(vaults)
    .flatMap((v) => v.items ?? [])
    .filter((i) => i.data?.type === "login" && i.state !== 2);
  return fromRecords(
    logins.map(({ data: { metadata = {}, content = {} } }) => ({
      name: metadata.name,
      notes: metadata.note,
      username: content.itemUsername || content.itemEmail || content.username, // newer exports split these
      password: content.password,
      url: content.urls?.[0],
    })),
  );
}

const csvField = (v: string) => (/[",\r\n]/.test(v) ? `"${v.replaceAll('"', '""')}"` : v);

/** Chrome's columns, which Bitwarden, 1Password and Proton Pass all import. */
export const toCsv = (items: Item[]) =>
  [["name", "url", "username", "password", "note"], ...items.map((i) => [i.name, i.urls[0] ?? "", i.username, i.password, i.notes])]
    .map((r) => r.map(csvField).join(","))
    .join("\r\n") + "\r\n";

/** Keeps notes and when each login last changed. Also what the encrypted export holds. */
export const toJson = (items: Item[]) =>
  JSON.stringify(
    {
      exported: new Date().toISOString(),
      items: items.map((i) => ({ name: i.name, url: i.urls[0] ?? "", username: i.username, password: i.password, notes: i.notes, updated: new Date(i.updated_at).toISOString() })),
    },
    null,
    2,
  );
