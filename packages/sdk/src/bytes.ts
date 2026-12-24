export const utf8 = (s: string) => new TextEncoder().encode(s);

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
