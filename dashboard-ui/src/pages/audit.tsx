import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";

import { useMe } from "../layout";
import { api, type AuditEvent, download, must, reasonHeader } from "../lib/api";
import { useFleet, useNames } from "../lib/fleet";
import { can, categories, detailName, detailValue, eventName, fullName, severities, site, summary } from "../lib/labels";
import { dateTime, short } from "../lib/time";
import { Badge, Button, type Column, ErrorNote, Facts, Icon, Notice, Page, Reason, reasonOk, Severity, Table } from "../ui";

const route = getRouteApi("/shell/audit");
const ranges: Record<string, [string, number]> = { "1h": ["1 giờ qua", 1], "24h": ["24 giờ qua", 24], "7d": ["7 ngày qua", 168], "30d": ["30 ngày qua", 720] };

export function ReasonGate({ onOk }: { onOk: (reason: string) => void }) {
  const [reason, setReason] = useState("");
  return (
    <form className="panel mx-auto mt-8 grid w-full max-w-lg gap-4 p-5" onSubmit={(e) => { e.preventDefault(); if (reasonOk(reason)) onOk(reason.trim()); }}>
      <h2 className="text-base font-semibold">Vì sao cần xem nhật ký web?</h2>
      <p>Nhật ký web là dữ liệu riêng tư của nhân viên. Lý do, tên bạn và những gì bạn xem được ghi lại cho kiểm toán.</p>
      <Reason value={reason} onChange={setReason} />
      <div><Button type="submit" kind="primary" disabled={!reasonOk(reason)}>Mở nhật ký web</Button></div>
    </form>
  );
}

const local = (iso?: string) => {
  if (!iso) return "";
  const d = new Date(iso);
  return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
};

export function Audit() {
  const me = useMe();
  const s = route.useSearch();
  const go = useNavigate({ from: "/audit" });
  const fleet = useFleet().data;
  const names = useNames();
  const [reason, setReason] = useState("");
  const [open, setOpen] = useState<AuditEvent>();
  const [text, setText] = useState(s.q ?? "");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<unknown>();
  const web = s.stream === "WEB" && can.web(me);
  const set = (patch: Partial<typeof s>) => { setOpen(undefined); go({ search: { ...s, ...patch } }); };
  useEffect(() => setText(s.q ?? ""), [s.q]);
  const chosen = useMemo<string[]>(() => s.category?.split(",") ?? [], [s.category]);
  const range = s.from || s.to ? "custom" : s.range && s.range in ranges ? s.range : "24h";

  const query = useMemo(() => ({
    from: s.from ?? new Date(Date.now() - (ranges[range]?.[1] ?? 24) * 3_600_000).toISOString(),
    ...(s.to && { to: s.to }), ...(s.q && { q: s.q }), ...(web && { stream: "WEB" as const }), ...(s.device && { device_id: s.device }), ...(s.user && { user_id: s.user }),
    ...(s.severity && !web && { min_severity: Number(s.severity) }), ...(chosen.length && !web && { category: chosen }),
  }), [s.from, s.to, s.q, s.device, s.user, s.severity, range, web, chosen]);
  const header = web ? reasonHeader(reason) : {};
  const q = useInfiniteQuery({
    queryKey: ["audit", query, web && reason], enabled: !web || !!reason, initialPageParam: "",
    queryFn: ({ pageParam: cursor }) => must(api.GET("/audit-events", { params: { query: { ...query, ...(cursor && { cursor }) }, header } })),
    getNextPageParam: (p) => p.next_cursor || undefined,
  });
  const rows = useMemo(() => q.data?.pages.flatMap((p) => p.items), [q.data]);
  const owners = useMemo(() => [...new Map(fleet?.filter((d) => d.owner_user_id).map((d) => [d.owner_user_id!, d.owner_name ?? ""]))].sort((a, b) => a[1].localeCompare(b[1], "vi")), [fleet]);
  const filtered = !!(s.q || s.device || s.user || s.severity || s.category || s.from || s.to || s.range);

  const exportCSV = async () => {
    setBusy(true);
    setFailed(undefined);
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) for (const x of [v].flat()) p.append(k, String(x));
    try {
      await download("/audit-events/export?" + p, "nhat-ky.csv", web ? reason : undefined);
    } catch (e) {
      setFailed(e);
    }
    setBusy(false);
  };

  const columns: Column<AuditEvent>[] = [
    { key: "at", head: "Nhận lúc", width: "9.5rem", cell: (e) => <span className="inline-flex items-center gap-1.5 tabular-nums"><time>{short(e.received_at)}</time>{skewed(e) && <span title={`Máy ghi ${dateTime(e.occurred_at)}. Lệch trên 5 phút: máy mất mạng một thời gian hoặc giờ máy sai.`}><Icon name="clock" className="text-warning" /><span className="sr-only">Lệch giờ</span></span>}</span> },
    { key: "sev", head: "Mức độ", width: "8rem", cell: (e) => <Severity event={e} /> },
    { key: "host", head: "Máy", width: "8rem", cell: (e) => <Link to="/devices/$id" params={{ id: e.device_id }} search={{}} onClick={(x) => x.stopPropagation()} className="text-ink" title={e.hostname}>{names(e.device_id, e.hostname)}</Link> },
    { key: "who", head: "Nhân viên", width: "11rem", cell: (e) => e.owner_name ?? "—" },
    { key: "type", head: "Sự kiện", width: "12rem", cell: (e) => <button type="button" className="hover:underline" onClick={() => setOpen(e)}>{eventName(e.event_type)}</button> },
    { key: "sum", head: "Chi tiết", cell: (e) => (web ? `${e.details.host ?? site(e.details.site_category)}${e.details.title ? ` · ${e.details.title}` : ""}` : summary(e)) },
  ];
  return (
    <Page title="Nhật ký" note="Hành vi trên máy trạm trong khoảng thời gian đã chọn. Mỗi dòng nối vào chuỗi hash để phát hiện việc sửa log." tools={<Button onClick={exportCSV} disabled={busy || (web && !reason)}>{busy ? "Đang xuất…" : "Xuất CSV"}</Button>}>
      <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Khoảng thời gian" className="field" value={range} onChange={(e) => set(e.target.value === "custom" ? { from: query.from, to: new Date().toISOString(), range: "" } : { range: e.target.value === "24h" ? "" : e.target.value, from: "", to: "" })}>
          {Object.entries(ranges).map(([k, [v]]) => <option key={k} value={k}>{v}</option>)}<option value="custom">Tự chọn</option>
        </select>
        {range === "custom" && (["from", "to"] as const).map((k) => (
          <label key={k} className="flex items-center gap-1.5">{k === "from" ? "Từ" : "Đến"}<input type="datetime-local" className="field" value={local(s[k])} onChange={(e) => e.target.value && set({ [k]: new Date(e.target.value).toISOString() })} /></label>
        ))}
        <select aria-label="Nhân viên" className="field max-w-48" value={s.user ?? ""} onChange={(e) => set({ user: e.target.value })}><option value="">Mọi nhân viên</option>{owners.map(([id, n]) => <option key={id} value={id}>{n}</option>)}</select>
        <select aria-label="Máy" className="field max-w-40" value={s.device ?? ""} onChange={(e) => set({ device: e.target.value })}><option value="">Mọi máy</option>{fleet?.map((d) => <option key={d.id} value={d.id}>{fullName(d)}</option>)}</select>
        {!web && <select aria-label="Mức độ" className="field" value={s.severity ?? ""} onChange={(e) => set({ severity: e.target.value })}><option value="">Mọi mức độ</option>{severities.map((n, i) => i > 0 && <option key={n} value={i}>Từ {n.toLowerCase()}</option>)}</select>}
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); set({ q: text.trim() }); }}>
          <input type="search" className="field w-60 min-w-0" aria-label="Tìm trong nội dung" placeholder="Tên file, remote, domain, tiến trình" minLength={3} value={text} onChange={(e) => { setText(e.target.value); if (!e.target.value) set({ q: "" }); }} /><Button type="submit">Tìm</Button>
        </form>
        {filtered && <Button kind="bare" onClick={() => go({ search: web ? { stream: "WEB" } : {} })}>Xóa bộ lọc</Button>}
      </div>
      <div role="group" aria-label="Loại sự kiện" className="flex flex-wrap gap-1.5">
        {!web && Object.entries(categories).map(([k, v]) => {
          const on = chosen.includes(k);
          return <button key={k} type="button" aria-pressed={on} onClick={() => set({ category: (on ? chosen.filter((c) => c !== k) : [...chosen, k]).join(",") })} className="flex h-8 items-center gap-1 rounded-full border border-line bg-surface px-3 hover:border-field aria-pressed:border-accent aria-pressed:bg-wash">{on && <Icon name="check" />}{v}</button>;
        })}
        {can.web(me) && <button type="button" aria-pressed={web} onClick={() => set({ stream: web ? "" : "WEB", category: "", severity: "" })} className="flex h-8 items-center gap-1 rounded-full border border-line bg-surface px-3 hover:border-field aria-pressed:border-accent aria-pressed:bg-wash">{web && <Icon name="check" />}Truy cập web</button>}
      </div>
      <ErrorNote error={failed} />
      {web && !reason ? <ReasonGate onOk={setReason} /> : (
        <div className="flex min-h-80 flex-1 gap-4">
          <Table label="Nhật ký" rows={rows} columns={open ? columns.filter((c) => c.key !== "who" && c.key !== "sum") : columns} id={(e) => e.event_id} selected={open?.event_id} onOpen={setOpen} error={rows ? undefined : q.error} retry={() => q.refetch()}
            more={{ has: q.hasNextPage, busy: q.isFetchingNextPage, load: q.fetchNextPage }} empty={<>Không có sự kiện nào khớp. {filtered && <Button className="ml-2" onClick={() => go({ search: {} })}>Xóa bộ lọc</Button>}</>} />
          {open && <EventPanel event={open} reason={web ? reason : undefined} onClose={() => setOpen(undefined)} />}
        </div>
      )}
    </Page>
  );
}

const skewed = (e: AuditEvent) => Math.abs(Date.parse(e.received_at) - Date.parse(e.occurred_at)) > 300_000;

const checks: [key: "content" | "previous" | "batch" | "signature", ok: string, bad: string][] = [
  ["content", "Nội dung khớp hash đã lưu", "Nội dung không khớp hash đã lưu"], ["previous", "Nối đúng với sự kiện trước", "Không nối được với sự kiện trước"],
  ["batch", "Khớp hash của gói gửi", "Không khớp hash của gói gửi"], ["signature", "Chữ ký của máy hợp lệ", "Chữ ký của máy không hợp lệ"],
];

export function EventPanel({ event: e, reason, onClose }: { event: AuditEvent; reason?: string; onClose: () => void }) {
  const params = { path: { id: e.event_id }, header: reasonHeader(reason) };
  const full = useQuery({ queryKey: ["event", e.event_id], queryFn: () => must(api.GET("/audit-events/{id}", { params })), staleTime: Infinity });
  const check = useQuery({ queryKey: ["verify", e.event_id], queryFn: () => must(api.GET("/audit-events/{id}/verify", { params })), staleTime: 0 });
  const payload = useMemo(() => { try { return JSON.parse(full.data?.payload ?? "null"); } catch { return null; } }, [full.data]);
  const rules = (payload?.rules ?? []) as { rule_id: string; version: number; points_x100: number }[];
  const v = check.data;
  return (
    <aside aria-label="Chi tiết sự kiện" className="panel w-[26rem] shrink-0 overflow-auto p-4 max-lg:fixed max-lg:inset-y-0 max-lg:right-0 max-lg:z-30 max-lg:max-w-full max-lg:rounded-none max-lg:shadow-2xl" onKeyDown={(k) => k.key === "Escape" && onClose()}>
      <div className="mb-3 flex items-start justify-between gap-2">
        <div className="grid gap-1"><h2 className="font-display text-lg font-semibold">{eventName(e.event_type)}</h2><Severity event={e} /></div>
        <Button kind="bare" onClick={onClose} aria-label="Đóng chi tiết" className="px-2"><Icon name="x" /></Button>
      </div>
      <div className="grid gap-4">
        {check.error ? <ErrorNote error={check.error} retry={() => check.refetch()} /> : !v ? <p className="text-dim">Đang kiểm chuỗi hash…</p> : (
          <details className="rounded-md border border-line p-2.5">
            <summary><Badge tone={v.valid ? "good" : "critical"} icon={v.valid ? "check" : "alert"}><strong>{v.valid ? "Chuỗi hash hợp lệ" : "Chuỗi hash không hợp lệ"}</strong></Badge></summary>
            <ul className="mt-2 grid gap-1">{checks.map(([k, ok, bad]) => <li key={k}><Badge tone={v[k] ? "good" : "critical"} icon={v[k] ? "check" : "x"}>{v[k] ? ok : bad}</Badge></li>)}</ul>
            {v.tombstone && <p className="mt-1 text-dim">Nội dung đã xóa theo hạn lưu, chỉ còn hash.</p>}
            <p className="mt-1 break-all text-dim">Khóa {v.key_id}</p>
          </details>
        )}
        <Facts items={[["Xảy ra", dateTime(e.occurred_at)], ["Máy chủ nhận", dateTime(e.received_at)], ...(e.hostname ? [["Máy", e.hostname] as [string, string]] : []), ...(e.owner_name ? [["Nhân viên", e.owner_name] as [string, string]] : []), ["Thứ tự", `${e.stream} #${e.seq}`]]} />
        {skewed(e) && <Notice tone="warning">Giờ xảy ra và giờ nhận lệch trên 5 phút: máy mất mạng một thời gian hoặc giờ máy sai.</Notice>}
        {e.incident_id && <Link to="/incidents/$id" params={{ id: e.incident_id }}>Mở sự cố liên quan</Link>}
        <section><h3 className="mb-1.5 font-semibold">Chi tiết</h3><Facts items={Object.entries(e.details).filter(([, x]) => x !== null).map(([k, x]) => [detailName(k), <span className="break-all">{detailValue(k, x)}</span>])} /></section>
        {rules.length > 0 && (
          <section><h3 className="mb-1.5 font-semibold">Luật đã khớp, tổng điểm {e.risk_score}</h3>
            <Facts items={rules.map((r) => [`${r.rule_id} v${r.version}`, `${(r.points_x100 / 100).toLocaleString("vi-VN")} điểm`])} />
          </section>
        )}
        <details><summary className="font-semibold">JSON gốc</summary>
          {full.error ? <ErrorNote error={full.error} /> : <pre className="mt-2 overflow-auto rounded bg-raised p-2 font-mono text-xs">{payload ? JSON.stringify(payload, null, 2) : full.data?.payload ?? "Đang tải…"}</pre>}
        </details>
      </div>
    </aside>
  );
}
