import { QueryClient } from "@tanstack/react-query";
import createClient, { type Middleware } from "openapi-fetch";

import type { components, paths } from "./schema";

type S = components["schemas"];
export type Me = S["Me"];
export type Device = S["Device"];
export type DeviceDetail = S["DeviceDetail"];
export type LockCommand = S["LockCommand"];
export type AuditEvent = S["AuditEvent"];
export type Incident = S["Incident"];
export type Rule = S["Rule"];
export type CurrentRule = S["CurrentRule"];
export type PolicySettings = S["PolicySettings"];
export type Role = Me["role"];

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 30_000, retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status < 500), refetchOnWindowFocus: false },
  },
});

const me = () => queryClient.getQueryData<Me>(["me"]);

const session: Middleware = {
  onRequest({ request }) {
    if (request.method !== "GET") request.headers.set("X-CSRF-Token", me()?.csrf_token ?? "");
    return request;
  },
};

export const api = createClient<paths>({ baseUrl: "/api/v1", querySerializer: { array: { style: "form", explode: true } } });
api.use(session);

export function goToLogin() {
  location.assign("/auth/login?next=" + encodeURIComponent(location.pathname + location.search));
}

async function toError(response: Response, body: unknown) {
  if (response.status === 401) goToLogin();
  const e = (body as { error?: { code: string; message: string } } | undefined)?.error;
  return new ApiError(response.status, e?.code ?? "http", e?.message ?? `Máy chủ trả lỗi ${response.status}.`);
}

/** Trả dữ liệu hoặc ném ApiError, để dùng thẳng trong queryFn và mutationFn. */
export async function must<T>(call: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  let r;
  try {
    r = await call;
  } catch {
    throw new ApiError(0, "network", "Không kết nối được tới máy chủ.");
  }
  if (!r.response.ok) throw await toError(r.response, r.error);
  return r.data as T;
}

export const reasonHeader = (reason?: string): { "X-Access-Reason"?: string } => (reason ? { "X-Access-Reason": encodeURIComponent(reason) } : {});

/** Tải file qua fetch vì thẻ <a download> không gửi được header lý do. */
export async function download(path: string, fallback: string, reason?: string) {
  const r = await fetch("/api/v1" + path, { headers: new Headers(reasonHeader(reason) as Record<string, string>) });
  if (!r.ok) throw await toError(r, await r.json().catch(() => undefined));
  const name = /filename="?([^";]+)/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? fallback;
  save(await r.blob(), name);
}

export function save(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  Object.assign(document.createElement("a"), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export const REAUTH = "dlp-reauth";

/** Chạy thao tác nhạy cảm; hết hạn xác thực thì mở cửa sổ đăng nhập lại rồi chạy tiếp, hộp thoại đang điền vẫn còn. */
export async function withStepUp<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (!(e instanceof ApiError && e.code === "step_up_required")) throw e;
  }
  const before = me()?.user_id;
  const popup = window.open("/auth/login?reauth&next=/reauthenticated", "dlp-reauth", "popup,width=520,height=680");
  if (!popup) throw new ApiError(0, "popup", "Trình duyệt chặn cửa sổ xác thực lại. Cho phép cửa sổ bật lên rồi thử lại.");
  await new Promise<void>((resolve, reject) => {
    const channel = new BroadcastChannel(REAUTH);
    const end = (settle: () => void) => {
      channel.close();
      clearInterval(timer);
      settle();
    };
    const timer = setInterval(() => popup.closed && end(() => reject(new ApiError(0, "cancelled", "Chưa xác thực lại nên thao tác chưa được gửi."))), 500);
    channel.onmessage = () => end(resolve);
  });
  const now = await queryClient.fetchQuery({ ...meQuery, staleTime: 0 });
  if (now.user_id !== before) {
    location.assign("/");
    throw new ApiError(0, "user_changed", "Bạn vừa đăng nhập bằng tài khoản khác.");
  }
  return run();
}

export const meQuery = { queryKey: ["me"], queryFn: () => must(api.GET("/me")), staleTime: Infinity };
