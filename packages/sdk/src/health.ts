// Password health, worked out on this device: reused, easy to guess, and old passwords.
import { ZxcvbnFactory } from "@zxcvbn-ts/core";
import { adjacencyGraphs, dictionary } from "@zxcvbn-ts/language-common";

const zxcvbn = new ZxcvbnFactory({ graphs: adjacencyGraphs, dictionary });
export const YEAR = 365 * 24 * 3600 * 1000;

interface Checkable {
  name: string;
  username: string;
  password: string;
  updated_at: number;
}

/** The same objects as given, grouped by what's wrong. An item can be in more than one group. */
export function checkHealth<T extends Checkable>(items: T[], now = Date.now()) {
  const byPassword = new Map<string, T[]>();
  for (const i of items) if (i.password) byPassword.set(i.password, [...(byPassword.get(i.password) ?? []), i]);
  return {
    reused: [...byPassword.values()].filter((g) => g.length > 1),
    // zxcvbn's 3 of 4: hard to guess even offline against a slow hash; the name and username count as known words
    weak: items.filter((i) => i.password && zxcvbn.check(i.password, [i.name, i.username]).score < 3),
    // ponytail: updated_at moves on any edit, not only a password change; track the password's own date if this misleads
    old: items.filter((i) => now - i.updated_at > YEAR),
  };
}
