export interface PasswordOptions {
  length: number;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  avoidSimilar: boolean; // drops l, 1, I, O, 0, o
}

const SETS = { upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", digits: "0123456789", symbols: "!@#$%^&*-_=+?" };

export const alphabet = (o: PasswordOptions) => {
  let chars = "abcdefghijklmnopqrstuvwxyz";
  for (const set of ["upper", "digits", "symbols"] as const) if (o[set]) chars += SETS[set];
  return o.avoidSimilar ? chars.replace(/[l1IO0o]/g, "") : chars;
};

/** Uniform pick from 0..n-1: values past the last full multiple of n are drawn again, so none is favoured. */
function randomIndex(n: number) {
  const limit = 2 ** 32 - (2 ** 32 % n);
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf);
  while (buf[0] >= limit);
  return buf[0] % n;
}

// ponytail: doesn't force one of each chosen kind; add that if sites start rejecting passwords
export function generatePassword(o: PasswordOptions): { password: string; bits: number } {
  const chars = alphabet(o);
  const password = Array.from({ length: o.length }, () => chars[randomIndex(chars.length)]).join("");
  return { password, bits: Math.floor(o.length * Math.log2(chars.length)) };
}
