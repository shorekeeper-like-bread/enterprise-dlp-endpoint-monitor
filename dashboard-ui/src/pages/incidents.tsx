import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { type ReactNode, useState } from "react";

import { useMe } from "../layout";
import { api, type AuditEvent, download, type Incident, must, queryClient, type Role } from "../lib/api";
import { useDevice, useNames } from "../lib/fleet";
import { can, categories, eventName, fullName, incidentStatus, summary, type Tone } from "../lib/labels";
import { dateTime, short } from "../lib/time";
import { LockDialog } from "../lock";
import { Actions, Button, type Column, Dialog, ErrorNote, Facts, Notice, Page, Pill, Reason, reasonOk, Risk, Severity, Table } from "../ui";
import { EventPanel } from "./audit";

const listRoute = getRouteApi("/shell/incidents");
const route = getRouteApi("/shell/incidents/$id");
const look: Record<Incident["status"], [Tone, string]> = { open: ["critical", "alert"], investigating: ["warning", "clock"], confirmed: ["serious", "alert"], false_positive: ["dim", "x"], closed: ["good", "check"] };
const IncidentState = ({ i }: { i: Incident }) => <Pill tone={look[i.status][0]} icon={look[i.status][1]}>{incidentStatus[i.status]}</Pill>;

export function IncidentTable(p: { rows: Incident[] | undefined; error?: unknown; retry: () => void; empty: ReactNode; more?: { has: boolean; busy: boolean; load: () => void } }) {
  const names = useNames();
  const go = useNavigate();
  const columns: Column<Incident>[] = [
    { key: "score", head: "Điểm", width: "8rem", cell: (i) => <Risk score={i.max_score} /> },
    { key: "sum", head: "Sự cố", cell: (i) => <Link to="/incidents/$id" params={{ id: i.id }} className="font-semibold text-ink" onClick={(e) => e.stopPropagation()}>{eventName(i.summary)}</Link> },
    { key: "host", head: "Máy", width: "8rem", cell: (i) => <span title={i.hostname}>{names(i.device_id, i.hostname)}</span> },
    { key: "who", head: "Nhân viên", width: "11rem", cell: (i) => i.owner_name ?? "—" },
    { key: "at", head: "Mở lúc", width: "9rem", cell: (i) => <time className="tabular-nums">{short(i.opened_at)}</time> },
    { key: "state", head: "Trạng thái", width: "11rem", cell: (i) => <IncidentState i={i} /> },
    { key: "to", head: "Người xử lý", width: "11rem", cell: (i) => i.assignee_name ?? "Chưa giao" },
  ];
  return <Table label="Sự cố" columns={columns} id={(i) => i.id} onOpen={(i) => go({ to: "/incidents/$id", params: { id: i.id } })} {...p} />;
}

export function Incidents() {
  const status = listRoute.useSearch().status === "all" ? "all" : "open";
  const go = useNavigate();
  const q = useInfiniteQuery({
    queryKey: ["incidents", "list", status], initialPageParam: "", refetchInterval: 15_000,
    queryFn: ({ pageParam: cursor }) => must(api.GET("/incidents", { params: { query: { status, ...(cursor && { cursor }) } } })),
    getNextPageParam: (p) => p.next_cursor || undefined,
  });
  return (
    <Page title="Sự cố" note="Hành vi vượt ngưỡng, cần người xem xét và kết luận." tools={
      <select aria-label="Lọc trạng thái" className="field" value={status} onChange={(e) => go({ to: "/incidents", search: { status: e.target.value === "all" ? "all" : "" } })}><option value="open">Đang mở</option><option value="all">Tất cả</option></select>
    }>
      <IncidentTable rows={q.data?.pages.flatMap((p) => p.items)} error={q.data ? undefined : q.error} retry={() => q.refetch()} more={{ has: q.hasNextPage, busy: q.isFetchingNextPage, load: q.fetchNextPage }}
        empty={status === "open" ? "Không có sự cố nào đang mở." : "Chưa có sự cố nào."} />
    </Page>
  );
}

export function IncidentPage() {
  const { id } = route.useParams();
  const me = useMe();
  const edit = can.editIncident(me);
  const q = useQuery({ queryKey: ["incident", id], queryFn: () => must(api.GET("/incidents/{id}", { params: { path: { id } } })) });
  const timeline = useQuery({ queryKey: ["incident-timeline", id], queryFn: () => must(api.GET("/incidents/{id}/timeline", { params: { path: { id } } })) });
  const admins = useQuery({ queryKey: ["admins"], queryFn: () => must(api.GET("/admins")) });
  const [open, setOpen] = useState<AuditEvent>();
  const [closing, setClosing] = useState<Incident["status"]>();
  const [locking, setLocking] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState<unknown>();
  const i = q.data?.incident;
  const d = useDevice(i?.device_id ?? "");
  const names = useNames();
  const run = async (f: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await f();
      queryClient.invalidateQueries({ queryKey: ["incident", id] });
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
      return true;
    } catch (e) {
      setError(e);
      return false;
    }
  };
  type Patch = { status?: Incident["status"]; assignee_id?: string; resolution?: string };
  const patch = (body: Patch) => run(() => must(api.PATCH("/incidents/{id}", { params: { path: { id } }, body })));
  if (!i) return <div className="p-4">{q.error ? <ErrorNote error={q.error} retry={() => q.refetch()} /> : <p className="text-dim">Đang tải…</p>}</div>;
  const done = ["confirmed", "false_positive", "closed"].includes(i.status);
  const columns: Column<AuditEvent>[] = [
    { key: "at", head: "Lúc", width: "6.5rem", cell: (e) => <time className="tabular-nums">{short(e.occurred_at)}</time> },
    { key: "sev", head: "Mức độ", width: "8rem", cell: (e) => <Severity event={e} /> },
    { key: "cat", head: "Nguồn", width: "8rem", cell: (e) => categories[e.category] ?? e.category },
    { key: "type", head: "Sự kiện", width: "11rem", cell: (e) => <button type="button" className={`hover:underline ${e.incident_id === id ? "font-semibold" : ""}`} onClick={() => setOpen(e)}>{eventName(e.event_type)}</button> },
    { key: "sum", head: "Chi tiết", cell: (e) => summary(e) },
  ];
  return (
    <Page title={eventName(i.summary)} note={`${names(i.device_id, i.hostname)}${i.owner_name ? `, ${i.owner_name}` : ""}. Mở lúc ${dateTime(i.opened_at)}`} tools={
      <>
        <Button onClick={() => run(() => download(`/incidents/${id}/evidence`, `bang-chung-${id}.zip`))}>Xuất gói bằng chứng</Button>
        {edit && !done && <Button onClick={() => setClosing("false_positive")}>Báo động giả</Button>}
        {can.lock(me) && d?.enroll_state === "active" && <Button kind="danger" onClick={() => setLocking(true)}>Khóa máy {names(i.device_id, i.hostname)}</Button>}
      </>
    }>
      <ErrorNote error={error} />
      <div className="flex min-h-0 flex-1 gap-4 max-lg:flex-none max-lg:flex-col">
        <div className="flex min-w-0 flex-1 flex-col gap-2 max-lg:h-96 max-lg:flex-none">
          <h2 className="font-semibold">Dòng thời gian, 30 phút trước và sau {timeline.data?.truncated && <span className="font-normal text-dim">(quá dài, chỉ hiện phần đầu)</span>}</h2>
          <Table label="Dòng thời gian sự cố" rows={timeline.data?.items} columns={columns} id={(e) => e.event_id} selected={open?.event_id} onOpen={setOpen} error={timeline.error} retry={() => timeline.refetch()} empty="Không có sự kiện nào quanh sự cố." />
        </div>
        {open ? <EventPanel event={open} onClose={() => setOpen(undefined)} /> : (
          <div className="grid w-[22rem] shrink-0 content-start gap-4 overflow-auto max-lg:w-full">
            <section className="panel grid gap-3 p-4">
              <Facts items={[
                ["Trạng thái", <IncidentState i={i} />], ["Điểm cao nhất", <Risk score={i.max_score} />], ["Máy", <Link to="/devices/$id" params={{ id: i.device_id }} search={{}}>{d ? fullName(d) : i.hostname}</Link>], ["Nhân viên", i.owner_name ?? "—"],
                ["Mở lúc", dateTime(i.opened_at)], ["Luật", i.rule_ids.join(", ") || "—"], ...(i.resolution ? [["Kết luận", i.resolution] as [string, string]] : []),
              ]} />
              {edit && (
                <>
                  <label><span className="label">Người xử lý</span>
                    <select className="field w-full" value={i.assignee_id ?? ""} onChange={(e) => e.target.value && patch({ assignee_id: e.target.value })}>
                      <option value="" disabled>Chưa giao</option>{admins.data?.items.filter((a) => can.editIncident({ role: a.role as Role })).map((a) => <option key={a.id} value={a.id}>{a.display_name}</option>)}
                    </select></label>
                  <div className="flex flex-wrap gap-2">
                    {i.status === "open" && <Button onClick={() => patch({ status: "investigating" })}>Bắt đầu điều tra</Button>}
                    {!done && <Button onClick={() => setClosing("confirmed")}>Xác nhận vi phạm</Button>}
                    {!done && <Button onClick={() => setClosing("closed")}>Đóng sự cố</Button>}
                    {done && <Button onClick={() => patch({ status: "investigating" })}>Mở lại</Button>}
                  </div>
                </>
              )}
            </section>
            <section className="panel grid gap-3 p-4">
              <h2 className="font-semibold">Ghi chú điều tra</h2>
              {q.data!.notes.map((n) => <article key={n.id}><p className="text-dim">{n.author}, {short(n.created_at)}</p><p className="whitespace-pre-line break-words">{n.body}</p></article>)}
              {!q.data!.notes.length && <p className="text-dim">Chưa có ghi chú.</p>}
              {edit && (
                <form className="grid gap-2" onSubmit={async (e) => { e.preventDefault(); if (note.trim() && await run(() => must(api.POST("/incidents/{id}/notes", { params: { path: { id } }, body: { body: note.trim() } })))) setNote(""); }}>
                  <textarea aria-label="Ghi chú mới" className="field w-full" rows={3} maxLength={5000} value={note} onChange={(e) => setNote(e.target.value)} />
                  <div><Button type="submit" disabled={!note.trim()}>Thêm ghi chú</Button></div>
                </form>
              )}
            </section>
          </div>
        )}
      </div>
      {closing && <Close status={closing} onClose={() => setClosing(undefined)} save={(resolution) => patch({ status: closing, resolution })} error={error} />}
      {locking && d && <LockDialog devices={[d]} incidentId={id} onClose={() => setLocking(false)} />}
    </Page>
  );
}

function Close({ status, save, onClose, error }: { status: Incident["status"]; save: (r: string) => Promise<boolean>; onClose: () => void; error: unknown }) {
  const [text, setText] = useState("");
  const [sent, setSent] = useState(false);
  return (
    <Dialog title={incidentStatus[status]!} onClose={onClose}>
      <form className="grid gap-4" onSubmit={async (e) => { e.preventDefault(); setSent(true); if (await save(text.trim())) onClose(); }}>
        {status === "false_positive" && <Notice tone="accent">Sự cố này sẽ hiện trong danh sách đề xuất chỉnh luật cho quản trị chính sách.</Notice>}
        <Reason label="Kết luận" hint="Tối thiểu 10 ký tự." value={text} onChange={setText} />
        {sent && <ErrorNote error={error} />}
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={!reasonOk(text)}>Lưu</Button></Actions>
      </form>
    </Dialog>
  );
}
