// SPDX-License-Identifier: MPL-2.0

// All requests go through here.

export class ApiError extends Error {
  status: number;
  code: string;
  detail: string;
  params: Record<string, unknown>;
  fields: Record<string, { code: string; detail: string }>;
  constructor(status: number, body: { code?: string; detail?: string; params?: Record<string, unknown>; fields?: { field: string; code: string; detail?: string }[] }) {
    super(body.code ?? "offline");
    this.status = status;
    this.code = body.code ?? "offline";
    this.detail = body.detail ?? "";
    this.params = body.params ?? {};
    this.fields = Object.fromEntries((body.fields ?? []).map((f) => [f.field, { code: f.code, detail: f.detail ?? "" }]));
  }
}

let loggedOut: (again?: boolean) => void = () => {};
/** onLoggedOut is called when the session has ended. */
export const onLoggedOut = (f: (again?: boolean) => void) => {
  loggedOut = f;
};
/** logout ends the session. If that fails, it throws: the session is still there then. */
export const logout = async () => {
  try {
    await request("POST", "/auth/logout");
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 401) throw e; // 401: it had ended already
  }
};
/** loginAgain ends the session. The address stays, so people come back to the same view. */
export const loginAgain = () => logout().then(() => loggedOut(true));

export async function request(method: string, path: string, body?: unknown, accept = "application/json"): Promise<Response> {
  let r: Response;
  try {
    r = await fetch("/api/v1" + path, {
      method,
      headers: { Accept: accept, "X-Hidvedo-Request": "1", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      redirect: "error",
    });
  } catch {
    throw new ApiError(0, {});
  }
  if (!r.ok) {
    const e = new ApiError(r.status, await r.json().catch(() => ({ code: "internal_error" })));
    if (e.code === "not_logged_in") loggedOut();
    throw e;
  }
  return r;
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await request(method, path, body);
  const text = await r.text();
  try {
    return (text ? JSON.parse(text) : undefined) as T;
  } catch {
    throw new ApiError(r.status, { code: "internal_error" }); // for example the page of a proxy
  }
}

export const get = <T>(path: string) => json<T>("GET", path);
export const post = <T>(path: string, body?: unknown) => json<T>("POST", path, body);
export const put = <T>(path: string, body: unknown) => json<T>("PUT", path, body);
export const patch = <T>(path: string, body: unknown) => json<T>("PATCH", path, body);
export const del = (path: string) => json<void>("DELETE", path);

/** all loads every page of a list. */
export async function all<T>(path: string): Promise<T[]> {
  const out: T[] = [];
  let cursor = "";
  do {
    const p: { items: T[]; next_cursor: string | null } = await get(`${path}${path.includes("?") ? "&" : "?"}limit=200${cursor && "&cursor=" + encodeURIComponent(cursor)}`);
    out.push(...p.items);
    cursor = p.next_cursor ?? "";
  } while (cursor);
  return out;
}
