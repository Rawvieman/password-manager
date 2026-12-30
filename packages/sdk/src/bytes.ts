import { hexToBytes } from "@noble/hashes/utils.js";

export const utf8 = (s: string) => new TextEncoder().encode(s);

export const fromBase64Url = (s: string): Uint8Array =>
  Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) =>
    c.charCodeAt(0),
  );

export const assertLength = (
  bytes: Uint8Array,
  length: number,
  name: string,
) => {
  if (bytes.length !== length)
    throw new Error(`${name} must be ${length} bytes`);
};

/** base64url without padding, the encoding the spec and @serenity-kit/opaque use. */
export const toBase64Url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

/** The 16 bytes of a UUID string, as used in associated data. */
export const uuidToBytes = (id: string): Uint8Array =>
  hexToBytes(id.replaceAll("-", ""));
