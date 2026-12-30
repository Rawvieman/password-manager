export const API = "http://127.0.0.1:3000";

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly retryAfter = 0, // seconds, from a 429
  ) {
    super(`server answered ${status}`);
  }
}

/** The raw request, for callers that read the status themselves (sync's 409s). */
export const request = (method: string, path: string, body?: unknown, token?: string) =>
  fetch(`${API}${path}`, {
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
