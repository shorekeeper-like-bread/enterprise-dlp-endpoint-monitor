import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";

import { api, type Device, must, queryClient } from "./api";
import { cpuName, machineName, plain } from "./labels";
import { useTopic } from "./live";
import { syncClock } from "./time";

const KEY = ["devices"];

async function load() {
  const all: Device[] = [];
  let cursor = "";
  do {
    const page = await must(api.GET("/devices", { params: { query: cursor ? { cursor } : {} } }));
    syncClock(page.server_time);
    all.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return all;
}

/** Toàn bộ thiết bị, giữ trong bộ nhớ và vá theo tin WebSocket. Đọc lại mỗi phút để bắt trạng thái mất tín hiệu. */
export const useFleet = () => useQuery({ queryKey: KEY, queryFn: load, staleTime: Infinity, refetchInterval: 60_000 });
export const useDevice = (id: string) => useFleet().data?.find((d) => d.id === id);

/** Bản ghi cũ của một máy đang chờ: cùng serial nghĩa là máy cài lại, xác nhận thì các bản ghi này tự nghỉ. */
export const olderRecords = (d: Device, fleet?: Device[]) =>
  d.enroll_state !== "pending" ? [] : (fleet?.filter((o) => o.id !== d.id && o.serial_number === d.serial_number && o.enroll_state !== "retired").sort((a, b) => Number(b.enroll_state === "active") - Number(a.enroll_state === "active") || b.created_at.localeCompare(a.created_at)) ?? []);

/** Tên hiển thị của máy trong các bảng chỉ có mã máy và tên Windows, như nhật ký và sự cố. */
export function useNames() {
  const fleet = useFleet().data;
  return useMemo(() => {
    const labels = new Map(fleet?.filter((d) => d.label).map((d) => [d.id, d.label]));
    return (id: string, hostname?: string | null) => labels.get(id) ?? hostname ?? "";
  }, [fleet]);
}

export function useFleetUpdates() {
  useTopic("fleet", (m) => {
    if (m.type !== "devices") return;
    const changed = new Map((m.data as Device[]).map((d) => [d.id, d]));
    queryClient.setQueryData<Device[]>(KEY, (old) => {
      if (!old) return old;
      const next = old.map((d) => {
        const n = changed.get(d.id);
        changed.delete(d.id);
        return n ?? d;
      });
      return changed.size ? [...next, ...changed.values()] : next;
    });
  });
}

const haystacks = new WeakMap<Device, string>();
export function matches(d: Device, words: string[]) {
  let h = haystacks.get(d);
  if (h === undefined) haystacks.set(d, (h = plain([d.label, d.hostname, cpuName(d), d.owner_name, d.internal_ip, d.serial_number, d.department, d.manufacturer, machineName(d), d.logon_account, d.logon_name].join(" "))));
  return words.every((w) => h.includes(w));
}
export const words = (q: string) => plain(q).split(/\s+/).filter(Boolean);

/** Phòng ban và số máy đang quản lý của mỗi phòng. */
export function byDepartment(fleet?: Device[]) {
  const n = new Map<string, number>();
  for (const d of fleet ?? []) if (d.department && (d.enroll_state === "active" || d.enroll_state === "pending")) n.set(d.department, (n.get(d.department) ?? 0) + 1);
  return [...n].sort((a, b) => plain(a[0]).localeCompare(plain(b[0]), "vi", { numeric: true }));
}
