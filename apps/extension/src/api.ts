import { getSetupKey } from "./storage";

// ponytail: the official server's address goes here once there is one
export const DEFAULT_SERVER = "http://127.0.0.1:3000";

let chosen: string | undefined;
/** Before an account exists here (sign-up, setting up this browser), the server the user picked. */
export const useServer = (server: string) => void (chosen = server);
/** The account's server: picked on this page, else the setup key's, else the default. */
export const serverUrl = async () => chosen ?? (await getSetupKey())?.server ?? DEFAULT_SERVER;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly retryAfter = 0, // seconds, from a 429
  ) {
    super(`server answered ${status}`);
  }
}

/** The raw request, for callers that read the status themselves (sync's 409s). */
export const request = async (method: string, path: string, body?: unknown, token?: string) =>
  fetch(`${await serverUrl()}${path}`, {
    method,
    headers: {
      ...(body !== undefined && { "content-type": "application/json" }),
      ...(token && { authorization: `Bearer ${token}` }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

/** A request that must succeed: anything but 2xx throws an ApiError. */
export async function call<T = void>(method: string, path: string, body?: unknown, token?: string): Promise<T> {
  const res = await request(method, path, body, token);
  if (!res.ok) throw new ApiError(res.status, Number(res.headers.get("retry-after")) || 0);
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const post = <T = void>(path: string, body: unknown, token?: string) => call<T>("POST", path, body, token);
