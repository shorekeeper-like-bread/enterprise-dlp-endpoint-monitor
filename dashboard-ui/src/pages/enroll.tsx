import { useQuery } from "@tanstack/react-query";
import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { useDeferredValue, useId, useMemo, useState } from "react";

import { assign, AssignDialog, DepartmentOptions, doubt, type Draft, NameAfter, Notified, otherUser, reloadMachines, RenameDialog, useDraft } from "../assign";
import { api, type Device, must, save, withStepUp } from "../lib/api";
import { byDepartment, matches, olderRecords, useFleet, words } from "../lib/fleet";
import { machineName, memory, nameOf, plain, specs, storage } from "../lib/labels";
import { ago, dateTime, useNow } from "../lib/time";
import { Actions, Button, type Column, Copy, Departments, Dialog, ErrorNote, Icon, Page, Pill, Table, Tabs, useSubmit } from "../ui";
import { State } from "./devices";

const route = getRouteApi("/shell/enroll");
const useCodes = () => useQuery({ queryKey: ["install-codes"], queryFn: () => must(api.GET("/enrollment-tokens")) });

export function Enroll() {
  const s = route.useSearch();
  const go = useNavigate({ from: "/enroll" });
  const fleet = useFleet();
  const [making, setMaking] = useState(false);
  const pending = useMemo(() => fleet.data?.filter((d) => d.enroll_state === "pending").sort((a, b) => b.created_at.localeCompare(a.created_at)), [fleet.data]);
  const tabs = { new: `Mới cài${pending?.length ? ` (${pending.length})` : ""}`, all: "Đang giám sát", codes: "Mã cài" };
  const tab = s.tab && s.tab in tabs ? (s.tab as keyof typeof tabs) : pending && !pending.length ? "all" : "new";
  return (
    <Page title="Máy và nhân viên" note="Máy nào cài phần mềm giám sát sẽ tự hiện ở đây, kèm hãng máy và người đang dùng." flow={tab !== "all"} tools={<Button kind="primary" onClick={() => setMaking(true)}>Tạo mã cài</Button>}>
      <Tabs label="Máy và nhân viên" flush tabs={tabs} value={tab} onChange={(t) => go({ search: { tab: t } })} />
      <ErrorNote error={fleet.data ? undefined : fleet.error} retry={() => fleet.refetch()} />
      <div role="tabpanel" aria-labelledby={"tab-" + tab} className="flex min-h-0 flex-1 flex-col gap-4">
        {tab === "new" && <New pending={pending} make={() => setMaking(true)} />}
        {tab === "all" && <Everyone fleet={fleet.data} />}
        {tab === "codes" && <Codes make={() => setMaking(true)} />}
      </div>
      {making && <CodeDialog onClose={() => setMaking(false)} />}
    </Page>
  );
}

const ready = (w: Draft) => !!(w.account.trim() && w.name.trim() && w.department.trim());

/** Sửa ngay trên dòng rồi xác nhận một lượt, vì đợt cài đầu có thể tới hàng trăm máy. */
const Pencil = ({ label, onClick }: { label: string; onClick: () => void }) => (
  <button type="button" aria-label={label} title={label} className="grid size-7 shrink-0 place-items-center rounded text-dim hover:bg-raised hover:text-ink" onClick={onClick}><Icon name="pencil" /></button>
);

function New({ pending, make }: { pending?: Device[]; make: () => void }) {
  const draft = useDraft();
  const fleet = useFleet().data;
  const now = useNow(5);
  const list = useId();
  const [edits, setEdits] = useState<Record<string, Partial<Draft>>>({});
  const [skipped, setSkipped] = useState<ReadonlySet<string>>(new Set());
  const [acked, setAcked] = useState(false);
  const [rename, setRename] = useState(true);
  const [open, setOpen] = useState<Device>();
  const [left, setLeft] = useState(0);
  const rows = pending?.map((d) => {
    const w = { ...draft(d), ...edits[d.id] };
    const why = doubt(d, fleet, now);
    return { d, w, why, old: olderRecords(d, fleet)[0], can: ready(w) && !why };
  }) ?? [];
  const chosen = rows.filter(({ d, can }) => can && !skipped.has(d.id));
  const need = chosen.some(({ w }) => !w.acked);
  const f = useSubmit(async () => {
    try {
      for (const [i, { d, w }] of chosen.entries()) {
        setLeft(chosen.length - i);
        await assign(d, w, acked, rename);
      }
      setAcked(false);
    } finally {
      setLeft(0);
      await reloadMachines(); // máy xác nhận xong trước khi lỗi thì vẫn phải biến khỏi danh sách
    }
  });
  if (!pending) return <p className="text-dim">Đang tải…</p>;
  if (!pending.length) return (
    <div className="panel grid justify-items-center gap-3 px-4 py-12 text-center">
      <Icon name="device" className="size-9! text-dim" />
      <p className="font-semibold">Không có máy nào đang chờ</p>
      <p className="max-w-md text-dim">Tạo mã cài cho một phòng ban rồi chạy lệnh cài trên máy nhân viên. Máy tự hiện ở đây sau vài giây, bạn chỉ cần xem lại rồi xác nhận.</p>
      <Button kind="primary" onClick={make}>Tạo mã cài</Button>
    </div>
  );
  const edit = (d: Device, patch: Partial<Draft>) => setEdits((e) => ({ ...e, [d.id]: { ...e[d.id], ...patch } }));
  return (
    <>
      <form className="grid grid-cols-[minmax(0,1fr)] gap-4" onSubmit={f.submit}>
        <div className="panel overflow-x-auto px-4 pb-2 pt-4">
          <table className="plain-table min-w-[58rem]" aria-label="Máy mới cài">
            <thead><tr>
              <th className="w-8"><input type="checkbox" className="align-middle" aria-label="Chọn mọi máy" checked={skipped.size === 0} onChange={(e) => setSkipped(new Set(e.target.checked ? [] : pending.map((d) => d.id)))} /></th>
              <th>Máy</th><th>Tài khoản Windows</th><th>Nhân viên</th><th>Phòng ban</th><th>Cài lúc</th><th><span className="sr-only">Thao tác</span></th>
            </tr></thead>
            <tbody>{rows.map(({ d, w, why, old, can }) => (
              <tr key={d.id}>
                <td><input type="checkbox" className="align-middle" aria-label={"Chọn " + d.hostname} disabled={!can} checked={can && !skipped.has(d.id)} onChange={() => setSkipped((s) => { const n = new Set(s); if (!n.delete(d.id)) n.add(d.id); return n; })} /></td>
                <td><span className="block font-semibold">{nameOf(d)}</span><span className="block text-dim">{machineName(d)}</span><span className="block text-dim">{specs(d)}</span>
                  {old && <span className="mt-1 block"><Pill tone={why ? "warning" : "accent"} icon={why ? "alert" : "device"} title={why || "Xác nhận thì bản ghi cũ tự nghỉ, nhật ký cũ vẫn giữ"}>{why ? "Cần xem lại, trùng với" : "Máy cài lại, thay cho"} {nameOf(old)}</Pill></span>}</td>
                <td>{d.logon_account ? <span className="break-all">{d.logon_account}</span> : <span className="text-dim">Chưa có ai đăng nhập</span>}</td>
                <td><input aria-label={"Tên nhân viên dùng " + d.hostname} className="field w-44" maxLength={100} value={w.name} onChange={(e) => edit(d, { name: e.target.value })} /></td>
                <td><input aria-label={"Phòng ban của " + d.hostname} className="field w-36" maxLength={100} list={list} autoComplete="off" value={w.department} onChange={(e) => edit(d, { department: e.target.value })} /></td>
                <td className="whitespace-nowrap">{ago(d.created_at, now)}</td>
                <td className="text-right"><Button onClick={() => setOpen(d)}>{d.logon_account ? "Chi tiết" : "Điền tay"}</Button></td>
              </tr>
            ))}</tbody>
          </table>
          <DepartmentOptions id={list} />
        </div>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          <NameAfter many checked={rename} onChange={setRename} />
          {need && <Notified many checked={acked} onChange={setAcked} />}
          <Button type="submit" kind="primary" disabled={f.busy || !chosen.length || (need && !acked)}>{left ? `Đang xác nhận, còn ${left} máy…` : `Xác nhận ${chosen.length} máy`}</Button>
        </div>
        <ErrorNote error={f.error} />
      </form>
      {open && <AssignDialog device={open} onClose={() => setOpen(undefined)} />} {/* ngoài form: form lồng nhau thì trình duyệt tải lại trang, thao tác mất */}
    </>
  );
}

function Everyone({ fleet }: { fleet?: Device[] }) {
  const s = route.useSearch();
  const go = useNavigate({ from: "/enroll" });
  const draft = useDraft();
  const now = useNow(5);
  const [open, setOpen] = useState<Device>();
  const [naming, setNaming] = useState<Device>();
  const q = useDeferredValue(s.q ?? "");
  const set = (patch: Partial<typeof s>) => go({ search: { ...s, tab: "all", ...patch }, replace: true });
  const managed = useMemo(() => fleet?.filter((d) => d.enroll_state === "active"), [fleet]);
  const rows = useMemo(() => {
    const w = words(q);
    return managed?.filter((d) => (!s.dept || d.department === s.dept) && matches(d, w)).sort((a, b) => nameOf(a).localeCompare(nameOf(b), "vi", { numeric: true }));
  }, [managed, q, s.dept]);
  const columns: Column<Device>[] = [
    { key: "host", head: "Máy", width: "14rem", cell: (d) => (
      <span className="flex items-center gap-1">
        <Link to="/devices/$id" params={{ id: d.id }} search={{}} className="truncate font-semibold text-ink">{nameOf(d)}</Link>
        <Pencil label={"Đổi tên " + d.hostname} onClick={() => setNaming(d)} />
        {d.label && <span className="min-w-0 shrink-[9] truncate text-dim" title={d.hostname}>{d.hostname}</span>}
      </span>
    ) },
    { key: "model", head: "Hãng, đời máy", width: "11rem", cell: (d) => <span title={machineName(d)}>{machineName(d)}</span> },
    { key: "spec", head: "RAM, ổ đĩa", width: "8.5rem", cell: (d) => <span title={specs(d)}>{[memory(d).replace(" RAM", ""), storage(d)].filter(Boolean).join(", ") || "—"}</span> },
    { key: "who", head: "Nhân viên", width: "11rem", cell: (d) => (
      <span className="flex items-center gap-1"><span className="truncate" title={d.owner_name ?? undefined}>{d.owner_name ?? "—"}</span><Pencil label={"Sửa " + d.hostname} onClick={() => setOpen(d)} /></span>
    ) },
    { key: "dept", head: "Phòng ban", width: "6.5rem", cell: (d) => d.department ?? "—" },
    { key: "acc", head: "Đang đăng nhập", width: "10rem", cell: (d) => (otherUser(d, draft(d)) ? <Pill tone="warning" icon="alert" title="Khác với nhân viên được ghi cho máy này">{d.logon_account}</Pill> : <span title={d.logon_name}>{d.logon_account || "—"}</span>) },
    { key: "state", head: "Trạng thái", width: "9rem", cell: (d) => <State d={d} now={now} /> },
  ];
  return (
    <>
      <Departments all={byDepartment(managed)} value={s.dept} onChange={(dept) => set({ dept })} />
      <input type="search" className="field w-80 max-w-full" aria-label="Tìm máy hoặc nhân viên" placeholder="Tìm tên máy, nhân viên, hãng, tài khoản" value={s.q ?? ""} onChange={(e) => set({ q: e.target.value })} />
      <Table label="Máy đang giám sát" rows={rows} columns={columns} id={(d) => d.id} empty={managed?.length ? "Không có máy nào khớp." : "Chưa có máy nào được giám sát."} />
      {open && <AssignDialog device={open} onClose={() => setOpen(undefined)} />}
      {naming && <RenameDialog device={naming} onClose={() => setNaming(undefined)} />}
    </>
  );
}

function Codes({ make }: { make: () => void }) {
  const codes = useCodes();
  const [busy, setBusy] = useState("");
  const f = useSubmit(async () => {
    await withStepUp(() => must(api.POST("/enrollment-tokens/{id}/revoke", { params: { path: { id: busy } } })));
    await codes.refetch();
  }, () => setBusy(""));
  const items = codes.data?.items;
  return (
    <section aria-label="Mã cài" className="panel overflow-x-auto p-4">
      <ErrorNote error={codes.error ?? f.error} />
      {!items ? <p className="text-dim">Đang tải…</p> : !items.length ? <p className="text-dim">Không có mã nào còn dùng được. <Button className="ml-2" onClick={make}>Tạo mã cài</Button></p> : (
        <table className="plain-table min-w-[36rem]"><thead><tr><th>Phòng ban</th><th>Đã cài</th><th>Tạo lúc</th><th>Hết hạn</th><th><span className="sr-only">Thao tác</span></th></tr></thead>
          <tbody>{items.map((c) => (
            <tr key={c.id}><td className="font-semibold">{c.department ?? "Không ghi sẵn"}</td><td className="tabular-nums">{c.used_count} / {c.max_uses} máy</td><td>{dateTime(c.created_at)}</td><td>{dateTime(c.expires_at)}</td>
              <td className="text-right">{busy === c.id ? <><Button kind="danger" disabled={f.busy} onClick={() => f.submit()}>Hủy mã này</Button> <Button onClick={() => setBusy("")}>Giữ lại</Button></> : <Button onClick={() => setBusy(c.id)}>Hủy…</Button>}</td></tr>
          ))}</tbody></table>
      )}
    </section>
  );
}

function CodeDialog({ onClose }: { onClose: () => void }) {
  const [department, setDepartment] = useState("");
  const [uses, setUses] = useState(50);
  const [days, setDays] = useState(30);
  const [made, setMade] = useState<{ command: string; script: string; expires_at: string }>();
  const list = useId();
  const f = useSubmit(async () => {
    setMade(await withStepUp(() => must(api.POST("/enrollment-tokens", { body: { max_uses: uses, valid_days: days, department } }))));
    await reloadMachines();
  });
  if (made) return (
    <Dialog title={`Cài máy cho phòng ${department}`} onClose={onClose}>
      <ol className="grid list-decimal gap-2 pl-5">
        <li><Button kind="primary" onClick={() => save(new Blob([made.script], { type: "application/octet-stream" }), `cai-dat-${plain(department).replace(/[^a-z0-9]+/g, "-")}.cmd`)}>Tải file cài</Button></li>
        <li>Chép file đó và <span className="font-mono">dlp-agent.msi</span> vào cùng một thư mục trên máy nhân viên, ví dụ bằng USB.</li>
        <li>Bấm đúp file cài, chọn Yes khi Windows hỏi quyền quản trị. Cài xong máy tự hiện ở tab Mới cài, kèm cấu hình và người đang dùng.</li>
      </ol>
      <details><summary className="cursor-pointer text-accent">Cài hàng loạt bằng GPO hoặc Intune</summary><div className="mt-2"><Copy label="Lệnh cài" text={made.command} /></div></details>
      <p className="text-dim">File chỉ tải được lúc này, cài được {uses} máy, tới {dateTime(made.expires_at)}. Ai có file này cũng đưa được máy vào danh sách chờ, nhưng máy chỉ được giám sát sau khi bạn xác nhận.</p>
      <Actions><Button kind="primary" onClick={onClose}>Xong</Button></Actions>
    </Dialog>
  );
  return (
    <Dialog title="Tạo mã cài" onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <label><span className="label">Phòng ban</span><input className="field w-full" required maxLength={100} list={list} autoComplete="off" value={department} onChange={(e) => setDepartment(e.target.value)} /><span className="mt-1 block text-dim">Máy cài bằng mã này được ghi sẵn phòng ban, bạn vẫn sửa được.</span></label>
        <DepartmentOptions id={list} />
        <div className="flex flex-wrap gap-4">
          <label><span className="label">Số máy</span><input type="number" min={2} max={1000} required className="field w-28" value={uses} onChange={(e) => setUses(e.target.valueAsNumber || 2)} /></label>
          <label><span className="label">Dùng được trong (ngày)</span><input type="number" min={1} max={90} required className="field w-28" value={days} onChange={(e) => setDays(e.target.valueAsNumber || 1)} /></label>
        </div>
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy}>Tạo mã</Button></Actions>
      </form>
    </Dialog>
  );
}
