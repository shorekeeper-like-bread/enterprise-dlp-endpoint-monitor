import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { useRef, useState } from "react";

import { Bars } from "../charts";
import { AssignDialog, RenameDialog } from "../assign";
import { useMe } from "../layout";
import { api, type AuditEvent, type Device, type DeviceDetail, must, reasonHeader } from "../lib/api";
import { useDevice, useFleet } from "../lib/fleet";
import { actor, appName, can, categories, connection, eventName, groups, isOnline, site, summary, cpuName, machineName, memory, nameOf, whose } from "../lib/labels";
import { useTopic } from "../lib/live";
import { ago, dateTime, duration, short, time, useNow } from "../lib/time";
import { LockDialog, LockHistory, UnlockDialog } from "../lock";
import { Removal } from "../removal";
import { Button, type Column, ErrorNote, Facts, Icon, Notice, Pill, Severity, Table, Tabs, useTitle } from "../ui";
import { EventPanel, ReasonGate } from "./audit";
import { LockBadge, RiskBadge } from "./devices";

const route = getRouteApi("/shell/devices/$id");
const all = { live: "Trực tiếp", timeline: "Dòng thời gian", web: "Nhật ký web", system: "Thay đổi hệ thống", lock: "Khóa & mở khóa", info: "Thiết bị" };
type Tab = keyof typeof all;

export function DevicePage() {
  const { id } = route.useParams();
  const s = route.useSearch();
  const go = useNavigate();
  const me = useMe();
  const fleet = useFleet();
  const d = useDevice(id);
  const now = useNow();
  const [dialog, setDialog] = useState<"lock" | "unlock" | "assign" | "rename">();
  useTitle((d && nameOf(d)) ?? "Thiết bị");
  const tabs = Object.fromEntries(Object.entries(all).filter(([k]) => k === "info" || (k === "web" ? can.web(me) : can.investigate(me)))) as Record<Tab, string>;
  const tab: Tab = s.tab && s.tab in tabs ? (s.tab as Tab) : (Object.keys(tabs)[0] as Tab);
  if (!d) return <div className="p-4">{fleet.error ? <ErrorNote error={fleet.error} retry={() => fleet.refetch()} /> : fleet.data ? <Notice tone="dim">Không tìm thấy máy này. <Link to="/devices">Về danh sách thiết bị</Link></Notice> : <p className="text-dim">Đang tải…</p>}</div>;
  const canLock = can.lock(me) && d.enroll_state === "active";
  const online = isOnline(d, now);
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-start justify-between gap-3 bg-surface px-3 pb-3 pt-3 sm:px-5">
        <div className="grid min-w-0 gap-2">
          <nav aria-label="Vị trí" className="flex items-center gap-1 text-dim"><Link to="/devices">Thiết bị</Link><Icon name="next" className="size-3!" /><span aria-current="page">{nameOf(d)}</span></nav>
          <h1 className="text-xl font-semibold">{nameOf(d)} <span className="font-normal text-dim">{whose(d)}{d.department && `, ${d.department}`}</span></h1>
          <div className="flex flex-wrap items-center gap-2">
            <Pill tone={online ? "good" : d.lost || d.removed ? "warning" : "dim"} icon={online ? "dot" : d.removed ? "x" : d.lost ? "alert" : "ring"}>{connection(d, now)}{!online && `, thấy lần cuối ${ago(d.last_seen_at, now)} trước`}</Pill>
            <LockBadge d={d} />
            <RiskBadge score={d.risk_score} />
            {d.removable_until && Date.parse(d.removable_until) > now && <Pill tone="warning" icon="alert">Đang cho phép gỡ</Pill>}
            <span className="pl-1 text-dim">IP {d.internal_ip ?? "—"}, agent {d.agent_version}, policy {d.policy_version}</span>
          </div>
        </div>
        <div className="flex gap-2">
          {can.policy(me) && <Button onClick={() => setDialog("rename")}>Đổi tên</Button>}
          {can.policy(me) && ["pending", "active"].includes(d.enroll_state) && <Button onClick={() => setDialog("assign")}>{d.enroll_state === "pending" ? "Xác nhận máy" : "Sửa nhân viên, phòng ban"}</Button>}
          {canLock && <>
            {(d.lock_state !== "UNLOCKED" || d.lock_pending) && <Button onClick={() => setDialog("unlock")}>Mở khóa</Button>}
            <Button kind="danger" onClick={() => setDialog("lock")}>Khóa máy</Button>
          </>}
        </div>
      </div>
      <div className="bg-surface"><Tabs label="Thông tin máy" tabs={tabs} value={tab} onChange={(t) => go({ to: "/devices/$id", params: { id }, search: { tab: t } })} /></div>
      <div role="tabpanel" aria-labelledby={"tab-" + tab} className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto p-3 sm:p-5" tabIndex={0}>
        {tab === "live" && <Live key={id} d={d} online={online} />}
        {tab === "timeline" && <Timeline key={id} id={id} />}
        {tab === "web" && <Web key={id} id={id} />}
        {tab === "system" && <System key={id} id={id} group={s.group} />}
        {tab === "lock" && <LockHistory key={id} device={d} canLock={canLock} />}
        {tab === "info" && <Info key={id} d={d} />}
      </div>
      {dialog === "assign" && <AssignDialog device={d} onClose={() => setDialog(undefined)} />}
      {dialog === "rename" && <RenameDialog device={d} onClose={() => setDialog(undefined)} />}
      {dialog === "lock" && <LockDialog devices={[d]} onClose={() => setDialog(undefined)} />}
      {dialog === "unlock" && <UnlockDialog device={d} onClose={() => setDialog(undefined)} />}
    </div>
  );
}

interface Telemetry {
  observed_at: string; live: boolean; session_state: string; idle_s: number; pending_events: number;
  foreground: { process_name?: string; publisher?: string; window_title?: string; title_redacted?: boolean; focused_since?: string };
  top_processes: { process_name?: string; pid?: number; cpu_permille?: number; rss_mb?: number }[];
}
const sessions: Record<string, string> = { active: "Đang hoạt động", locked: "Đang khóa màn hình", idle: "Đang rảnh", disconnected: "Đã ngắt", none: "Chưa ai đăng nhập" };
const KEEP = 200;

function Live({ d, online }: { d: Device; online: boolean }) {
  const now = useNow();
  const [t, setT] = useState<Telemetry>();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [refused, setRefused] = useState<string>();
  const held = useRef<AuditEvent[]>([]);
  const [waiting, setWaiting] = useState(0);
  const add = (more: AuditEvent[]) => setEvents((old) => {
    const seen = new Set(old.map((e) => e.event_id));
    return [...more.filter((e) => !seen.has(e.event_id)), ...old].slice(0, KEEP);
  });
  useQuery({
    queryKey: ["live-start", d.id],
    queryFn: async () => {
      const page = await must(api.GET("/audit-events", { params: { query: { device_id: d.id } } }));
      add(page.items.slice(0, 50));
      return page.items.length;
    },
  });
  useTopic("device:" + d.id, (m) => {
    if (m.type === "telemetry") setT(m.data as Telemetry);
    if (m.type === "error") setRefused((m.data as { message: string }).message);
    if (m.type === "events") {
      const more = [...(m.data as AuditEvent[])].reverse();
      if (paused) {
        held.current = [...more, ...held.current].slice(0, KEEP);
        setWaiting(held.current.length);
      } else add(more);
    }
  });
  const resume = () => {
    add(held.current);
    held.current = [];
    setWaiting(0);
    setPaused(false);
  };
  const f = t?.foreground;
  return (
    <div className="grid min-h-0 flex-1 gap-4 max-lg:content-start lg:grid-cols-[minmax(20rem,2fr)_3fr]">
      <div className="grid content-start gap-4">
        {refused && <Notice tone="critical">{refused}</Notice>}
        <section className="panel p-4" aria-label="Ứng dụng đang dùng" data-since={f?.focused_since && Date.parse(f.focused_since)}>
          <h2 className="mb-2 text-dim">Ứng dụng đang dùng</h2>
          {!online ? <p>Máy không có tín hiệu nên không xem trực tiếp được.</p> : !t?.live ? <p className="text-dim">Đang chờ máy chuyển sang chế độ trực tiếp…</p> : (
            <>
              <p className="font-display text-2xl font-semibold">{appName(f?.process_name ?? "") || "Không có cửa sổ nào"}</p>
              <p className="break-words">{f?.title_redacted ? <span className="text-dim">Tiêu đề không được ghi</span> : f?.window_title}</p>
              <p className="mt-1 text-dim">{f?.publisher}{f?.focused_since && `${f.publisher ? ", " : ""}đã mở ${duration(Math.max(0, (now - Date.parse(f.focused_since)) / 1000))}`}</p>
              <p className="mt-2">Phiên: {sessions[t.session_state] ?? t.session_state}{t.idle_s >= 60 && `, không thao tác ${duration(t.idle_s)}`}</p>
            </>
          )}
        </section>
        {online && t?.live && (
          <section className="panel p-4">
            <table className="w-full tabular-nums">
              <caption className="mb-2 text-left text-dim">Tiến trình tốn CPU nhất</caption>
              <thead><tr><th className="text-left">Chương trình</th><th className="text-right">CPU</th><th className="text-right">RAM</th></tr></thead>
              <tbody>{t.top_processes.slice(0, 5).map((p, i) => (
                <tr key={i}><td className="py-0.5">{p.process_name}</td><td className="text-right">{((p.cpu_permille ?? 0) / 10).toLocaleString("vi-VN", { minimumFractionDigits: 1 })}%</td><td className="text-right">{(p.rss_mb ?? 0).toLocaleString("vi-VN")} MB</td></tr>
              ))}</tbody>
            </table>
          </section>
        )}
        {t && online && <p className="text-dim">Cập nhật {ago(t.observed_at, now)}{t.pending_events > 0 && `, còn ${t.pending_events} sự kiện chưa gửi`}. Chỉ có metadata, không có hình ảnh màn hình.</p>}
      </div>
      <section className="panel flex min-h-0 min-w-0 flex-col max-lg:h-96" aria-label="Sự kiện mới nhất">
        <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
          <h2 className="text-base font-semibold">Sự kiện mới nhất</h2>
          <Button onClick={paused ? resume : () => setPaused(true)}>{paused ? `Chạy tiếp${waiting ? ` (${waiting} mới)` : ""}` : "Tạm dừng"}</Button>
        </div>
        <ol tabIndex={0} aria-label="Danh sách sự kiện" className="min-h-0 flex-1 overflow-auto">
          {events.map((e) => (
            <li key={e.event_id} className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 border-b border-line px-4 py-2 sm:grid-cols-[5.5rem_9rem_minmax(0,1fr)]">
              <time className="tabular-nums text-dim">{short(e.received_at)}</time><span>{eventName(e.event_type)}</span><span className="truncate max-sm:col-start-2 max-sm:text-dim" title={summary(e)}>{summary(e)}</span>
            </li>
          ))}
          {!events.length && <li className="p-6 text-center text-dim">Chưa có sự kiện nào trong 24 giờ qua.</li>}
        </ol>
      </section>
    </div>
  );
}

const DAY = 86_400_000;
const weekAgo = () => new Date(Math.floor(Date.now() / 60_000) * 60_000 - 7 * DAY).toISOString();
interface Pages { pages: { items: AuditEvent[]; next_cursor: string }[] }
const flat = (d?: Pages) => d?.pages.flatMap((p) => p.items);
const next = { initialPageParam: "", getNextPageParam: (p: { next_cursor: string }) => p.next_cursor || undefined };
const more = (q: { hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage: () => void }) => ({ has: q.hasNextPage, busy: q.isFetchingNextPage, load: q.fetchNextPage });

function Timeline({ id }: { id: string }) {
  const [from] = useState(weekAgo);
  const [open, setOpen] = useState<AuditEvent>();
  const q = useInfiniteQuery({ queryKey: ["timeline", id, from], ...next, queryFn: ({ pageParam: cursor }) => must(api.GET("/audit-events", { params: { query: { device_id: id, from, ...(cursor && { cursor }) } } })) });
  const columns: Column<AuditEvent>[] = [
    { key: "at", head: "Lúc", width: "9rem", cell: (e) => <time className="tabular-nums">{short(e.received_at)}</time> },
    { key: "sev", head: "Mức độ", width: "8rem", cell: (e) => <Severity event={e} /> },
    { key: "cat", head: "Loại", width: "9rem", cell: (e) => categories[e.category] ?? e.category },
    { key: "type", head: "Sự kiện", width: "12rem", cell: (e) => <button type="button" className="hover:underline" onClick={() => setOpen(e)}>{eventName(e.event_type)}</button> },
    { key: "sum", head: "Chi tiết", cell: (e) => summary(e) },
    { key: "inc", head: "Sự cố", width: "6rem", cell: (e) => e.incident_id && <Link to="/incidents/$id" params={{ id: e.incident_id }} onClick={(x) => x.stopPropagation()}>Mở</Link> },
  ];
  return (
    <div className="flex min-h-80 flex-1 gap-4">
      <Table label="Dòng thời gian 7 ngày" rows={flat(q.data)} columns={columns} id={(e) => e.event_id} selected={open?.event_id} onOpen={setOpen} error={q.data ? undefined : q.error} retry={() => q.refetch()} more={more(q)} empty="Máy này chưa gửi sự kiện nào trong 7 ngày qua." />
      {open && <EventPanel event={open} onClose={() => setOpen(undefined)} />}
    </div>
  );
}

function Web({ id }: { id: string }) {
  const [reason, setReason] = useState("");
  const [from] = useState(weekAgo);
  const [text, setText] = useState("");
  const [find, setFind] = useState("");
  const q = useInfiniteQuery({
    queryKey: ["web", id, from, find, reason], ...next, enabled: !!reason, gcTime: 0,
    queryFn: ({ pageParam: cursor }) => must(api.GET("/devices/{id}/web-visits", { params: { path: { id }, query: { from, ...(find && { q: find }), ...(cursor && { cursor }) }, header: reasonHeader(reason) } })),
  });
  if (!reason) return <ReasonGate onOk={setReason} />;
  const sites = q.data?.pages[0]?.summary ?? [];
  const columns: Column<AuditEvent>[] = [
    { key: "at", head: "Lúc", width: "9rem", cell: (e) => <time className="tabular-nums">{short(String(e.details.first_at ?? e.occurred_at))}</time> },
    { key: "host", head: "Trang", width: "16rem", cell: (e) => (e.details.host ? String(e.details.host) : <span className="text-dim">Không ghi tên trang</span>) },
    { key: "title", head: "Tiêu đề", cell: (e) => String(e.details.title ?? "—") },
    { key: "cat", head: "Loại trang", width: "9rem", cell: (e) => site(e.details.site_category) },
    { key: "sec", head: "Thời gian xem", width: "8rem", cell: (e) => duration(Number(e.details.active_s ?? 0)) },
    { key: "br", head: "Trình duyệt", width: "7rem", cell: (e) => ({ chrome: "Chrome", edge: "Edge" })[String(e.details.browser)] ?? String(e.details.browser ?? "—") },
  ];
  return (
    <>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <form onSubmit={(e) => { e.preventDefault(); setFind(text.trim()); }} className="flex gap-2">
          <input type="search" className="field w-64 min-w-0" aria-label="Tìm trang hoặc tiêu đề" placeholder="Tìm trang hoặc tiêu đề" minLength={3} value={text} onChange={(e) => { setText(e.target.value); if (!e.target.value) setFind(""); }} /><Button type="submit">Tìm</Button>
        </form>
        <p className="text-dim">7 ngày qua. Lần xem này đã ghi vào nhật ký quản trị với lý do: {reason}</p>
      </div>
      {sites.length > 0 && <section className="panel p-4"><Bars label="Thời gian xem theo loại trang" items={[...sites].sort((a, b) => b.active_s - a.active_s).slice(0, 6).map((c) => ({ name: site(c.category), value: c.active_s, text: duration(c.active_s), title: `${site(c.category)}: ${duration(c.active_s)}, ${c.visits} lượt` }))} /></section>}
      <div className="flex min-h-64 flex-1"><Table label="Nhật ký web" rows={flat(q.data as Pages | undefined)} columns={columns} id={(e) => e.event_id} error={q.data ? undefined : q.error} retry={() => q.refetch()} more={more(q)} empty="Không có lượt truy cập nào khớp." /></div>
    </>
  );
}

function System({ id, group }: { id: string; group?: string }) {
  const go = useNavigate();
  const [from] = useState(() => new Date(Math.floor(Date.now() / 60_000) * 60_000 - 30 * DAY).toISOString());
  const [open, setOpen] = useState<AuditEvent>();
  const q = useInfiniteQuery({ queryKey: ["system", id, from, group], ...next, queryFn: ({ pageParam: cursor }) => must(api.GET("/devices/{id}/system-changes", { params: { path: { id }, query: { from, ...(group && { group }), ...(cursor && { cursor }) } } })) });
  const val = (v: unknown) => (v === null || v === undefined || v === "" ? <span className="text-dim">không có</span> : <span title={String(v)}>{String(v)}</span>);
  const columns: Column<AuditEvent>[] = [
    { key: "at", head: "Lúc", width: "9rem", cell: (e) => <time className="tabular-nums">{short(e.occurred_at)}</time> },
    { key: "group", head: "Nhóm", width: "8rem", cell: (e) => groups[String(e.details.group)] ?? eventName(e.event_type) },
    { key: "obj", head: "Đối tượng", width: "13rem", cell: (e) => <button type="button" className="hover:underline" onClick={() => setOpen(e)}>{String(e.details.object ?? "—")}</button> },
    { key: "old", head: "Giá trị cũ", cell: (e) => val(e.details.old_value) },
    { key: "new", head: "Giá trị mới", cell: (e) => val(e.details.new_value) },
    { key: "who", head: "Người thực hiện", width: "11rem", cell: (e) => actor(e).name },
    { key: "conf", head: "Độ tin cậy", width: "8rem", cell: (e) => actor(e).confidence },
  ];
  return (
    <>
      <div>
        <select aria-label="Nhóm thay đổi" className="field" value={group ?? ""} onChange={(e) => go({ to: "/devices/$id", params: { id }, search: { tab: "system", group: e.target.value }, replace: true })}>
          <option value="">Mọi nhóm</option>{Object.entries(groups).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <span className="ml-3 text-dim">30 ngày qua</span>
      </div>
      <div className="flex min-h-64 flex-1 gap-3">
        <Table label="Thay đổi hệ thống" rows={flat(q.data)} columns={columns} id={(e) => e.event_id} selected={open?.event_id} onOpen={setOpen} error={q.data ? undefined : q.error} retry={() => q.refetch()} more={more(q)} empty="Không có thay đổi nào khớp." />
        {open && <EventPanel event={open} onClose={() => setOpen(undefined)} />}
      </div>
    </>
  );
}

const Lines = ({ of }: { of?: string[] }) => (of?.length ? <>{of.map((x, i) => <span key={i} className="block">{x}</span>)}</> : <>Chưa rõ</>);
const parts: Record<string, string> = { ok: "Tốt", connected: "Đã kết nối", lost: "Mất kết nối" };
function Info({ d }: { d: Device }) {
  const q = useQuery({ queryKey: ["device", d.id], queryFn: () => must(api.GET("/devices/{id}", { params: { path: { id: d.id } } })) });
  const x = q.data as DeviceDetail | undefined;
  const h = x?.health;
  const mayRemove = can.policy(useMe()) && d.enroll_state === "active" && d.os_platform === "windows";
  return (
    <div className="grid content-start gap-4 lg:grid-cols-2">
      <ErrorNote error={q.error} retry={() => q.refetch()} />
      <section className="panel p-4"><h2 className="mb-3 text-base font-semibold">Phần cứng và hệ điều hành</h2>
        <Facts items={[...(d.label ? [["Tên đã đặt", d.label] as [string, string]] : []), ["Tên trong Windows", d.hostname], ["Hãng, đời máy", machineName(d)], ["Serial", d.serial_number],
          ["CPU", cpuName(d) ? `${cpuName(d)}${d.hardware.threads ? `, ${d.hardware.threads} luồng` : ""}` : "Chưa rõ"], ["RAM", memory(d).replace(" RAM", "") || "Chưa rõ"], ["Ổ đĩa", <Lines of={d.hardware.disks?.map((x) => `${x.model || "Không rõ tên"}, ${x.size_gb} GB`)} />], ["Card màn hình", <Lines of={d.hardware.gpus} />],
          ["Hệ điều hành", `${d.hardware.os_name || { windows: "Windows", linux: "Linux", macos: "macOS" }[d.os_platform]} (${d.os_version})`], ["Đang đăng nhập", [d.logon_name, d.logon_account].filter(Boolean).join(", ") || "Chưa rõ"], ["IP nội bộ", d.internal_ip ?? "—"], ["Thấy lần cuối", d.last_seen_at ? dateTime(d.last_seen_at) : "Chưa từng"]]} />
      </section>
      <section className="panel p-4"><h2 className="mb-3 text-base font-semibold">Agent</h2>
        <Facts items={[
          ["Phiên bản", d.agent_version], ["Policy", d.policy_version], ["Tiến trình bảo vệ", parts[h?.guard ?? ""] ?? (h?.guard || "Chưa rõ")], ["Tiến trình phiên", parts[h?.session_helper ?? ""] ?? (h?.session_helper || "Chưa rõ")],
          ["Sự kiện ETW bị mất", h?.etw_events_lost ?? "0"], ...Object.entries(h?.browser_ext ?? {}).map(([b, s]): [string, string] => [`Extension ${b}`, parts[s] ?? s]), ["Khả năng", d.capabilities.join(", ") || "—"],
        ]} />
      </section>
      {mayRemove && <Removal d={d} allowed={!!h?.uninstall_allowed} known={!!x} refresh={q.refetch} />}
      <section className="panel overflow-x-auto p-4 lg:col-span-2"><h2 className="mb-3 text-base font-semibold">Chứng chỉ</h2>
        <table className="plain-table"><thead><tr><th>Số serial</th><th>Hết hạn</th><th>Trạng thái</th></tr></thead>
          <tbody>{x?.certificates.map((c) => <tr key={c.serial}><td className="break-all font-mono">{c.serial}</td><td>{dateTime(c.not_after)}</td><td>{c.revoked_at ? `Thu hồi lúc ${dateTime(c.revoked_at)}` : Date.parse(c.not_after) < Date.now() ? "Hết hạn" : "Còn hiệu lực"}</td></tr>)}</tbody></table>
        {h && <p className="mt-3 text-dim">Đọc lúc {time(q.dataUpdatedAt)}</p>}
      </section>
    </div>
  );
}
