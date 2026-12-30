export const API = "http://127.0.0.1:3000";

export class ApiError extends Error {
  constructor(readonly status: number) {
    super(`server answered ${status}`);
  }
}

export async function post<T = void>(path: string, body: unknown, token?: string): Promise<T> {
  const res = await fetch(`${API}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(token && { authorization: `Bearer ${token}` }),
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new ApiError(res.status);
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}
