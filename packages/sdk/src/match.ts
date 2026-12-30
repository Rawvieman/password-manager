// Which saved logins belong to the page the user is on (spec Section 4.6). Like Proton Pass: the same
// site, meaning the same registrable domain under the public suffix list, so accounts.example.com and
// www.example.com match but alice.github.io and bob.github.io don't. The scheme must match too, so an
// http page never gets a login saved for https.
import { getDomain } from "tldts";

const parse = (url: string) => {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`);
  } catch {
    return undefined;
  }
};

/** 2 for the exact origin, 1 for the same site, 0 for no match. */
export function matchLevel(saved: string, pageOrigin: string): 0 | 1 | 2 {
  const a = parse(saved);
  const b = parse(pageOrigin);
  if (!a || !b || !/^https?:$/.test(b.protocol) || a.protocol !== b.protocol) return 0;
  if (a.origin === b.origin) return 2;
  // IP addresses and names like "localhost" have no registrable domain: only the exact origin counts
  const site = getDomain(b.hostname, { allowPrivateDomains: true });
  return site && getDomain(a.hostname, { allowPrivateDomains: true }) === site ? 1 : 0;
}

/** The best match among an item's addresses. */
export const bestMatch = (urls: string[], pageOrigin: string) => Math.max(0, ...urls.map((u) => matchLevel(u, pageOrigin))) as 0 | 1 | 2;
