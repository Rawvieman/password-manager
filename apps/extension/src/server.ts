// Which server an account lives on (spec Section 4.13). Chosen once, at sign-up or when setting up a browser.
import { DEFAULT_SERVER, useServer } from "./api";
import { fieldError } from "./ui";

const local = (host: string) => host === "localhost" || host === "127.0.0.1";

/** "" is the default server. Otherwise an https address, or http on this machine for development. */
export function parseServer(raw: string): string | Error {
  const text = raw.trim();
  if (!text) return DEFAULT_SERVER;
  let url: URL;
  try {
    // no scheme: https, except on this machine, where dev servers are plain http
    url = new URL(/^[a-z]+:\/\//i.test(text) ? text : `${/^(localhost|127\.0\.0\.1)(:|\/|$)/i.test(text) ? "http" : "https"}://${text}`);
  } catch {
    return new Error("That isn't a web address. Try something like https://vault.example.com.");
  }
  // Chrome's parser lets "not a url" through as a host; a real host is letters, digits, dots and dashes
  if (!/^([a-z0-9-]+\.)*[a-z0-9-]+$|^\[[0-9a-f:.]+\]$/i.test(url.hostname) || url.username || url.password)
    return new Error("That isn't a web address. Try something like https://vault.example.com.");
  if (url.protocol !== "https:" && !(url.protocol === "http:" && local(url.hostname)))
    return new Error("Use an https:// address. Plain http only works for localhost.");
  return url.origin + url.pathname.replace(/\/+$/, ""); // a server can live under a path, like /vault
}

/**
 * Reads the server field, checks a server answers there, and points every request at it.
 * Returns false after showing an error under the field.
 * No permission prompt: the content script runs on <all_urls>, which already lets extension pages
 * call any server without CORS. If that script is ever narrowed, request the origin here instead.
 */
export async function chooseServer(field: HTMLInputElement): Promise<boolean> {
  const server = parseServer(field.value);
  const fail = (message: string) => {
    field.closest("details")?.setAttribute("open", "");
    fieldError(field, message).focus();
    return false;
  };
  if (server instanceof Error) return fail(server.message);
  const ok = await fetch(`${server}/health`, { signal: AbortSignal.timeout(8000) }).then((r) => r.ok, () => false);
  if (!ok) return fail(server === DEFAULT_SERVER ? "Can't reach the server. Check your connection and try again." : "No password manager server answered there. Check the address.");
  useServer(server);
  return true;
}

/** How Settings names the server. */
export const serverName = (server = DEFAULT_SERVER) => (server === DEFAULT_SERVER ? "Official server" : server.replace(/^https:\/\//, ""));
