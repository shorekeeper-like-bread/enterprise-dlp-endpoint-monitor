import { useSyncExternalStore } from "react";

let offset = 0;
/** Tuổi heartbeat tính theo giờ máy chủ, vì đồng hồ máy admin có thể lệch. */
export function syncClock(serverTime: string) {
  offset = Date.parse(serverTime) - Date.now();
}
export const serverNow = () => Date.now() + offset;

let now = Date.now();
const watchers = new Set<() => void>();
setInterval(() => {
  now = serverNow();
  watchers.forEach((w) => w());
}, 1000);

/** Giờ máy chủ, làm mới theo bước `step` giây để bảng lớn không vẽ lại mỗi giây. */
export const useNow = (step = 1) =>
  useSyncExternalStore(
    (w) => (watchers.add(w), () => watchers.delete(w)),
    () => Math.floor(now / 1000 / step) * step * 1000,
  );

const clock = new Intl.DateTimeFormat("vi-VN", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const day = new Intl.DateTimeFormat("vi-VN", { day: "2-digit", month: "2-digit" });
const full = new Intl.DateTimeFormat("vi-VN", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });

type When = string | number | Date;
export const time = (t: When) => clock.format(new Date(t));
export const date = (t: When) => day.format(new Date(t));
export const dateTime = (t: When) => full.format(new Date(t));
/** Cùng ngày thì chỉ hiện giờ. */
export const short = (t: When) => (new Date(t).toDateString() === new Date(serverNow()).toDateString() ? time(t) : `${date(t)} ${time(t)}`);

export function ago(t: string | null, at: number) {
  if (!t) return "chưa từng";
  const s = Math.max(0, Math.round((at - Date.parse(t)) / 1000));
  if (s < 5) return "vừa xong";
  if (s < 60) return `${s} giây`;
  if (s < 3600) return `${Math.floor(s / 60)} phút`;
  if (s < 86400) return `${Math.floor(s / 3600)} giờ`;
  return `${Math.floor(s / 86400)} ngày`;
}

export function duration(s: number) {
  if (s < 60) return `${Math.round(s)} giây`;
  if (s < 3600) return `${Math.floor(s / 60)} phút`;
  return `${Math.floor(s / 3600)} giờ ${Math.floor((s % 3600) / 60)} phút`;
}
