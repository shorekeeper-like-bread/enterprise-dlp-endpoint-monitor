import { getRouteApi, Link, useNavigate } from "@tanstack/react-router";
import { useDeferredValue, useMemo, useState } from "react";

import { useMe } from "../layout";
import type { Device } from "../lib/api";
import { byDepartment, matches, useFleet, words } from "../lib/fleet";
import { appName, can, fullName, isOnline, machineName, nameOf, plain, riskTone, specs, type Status, status, statusDetail, statuses } from "../lib/labels";
import { ago, useNow } from "../lib/time";
import { ApproveBulkDialog, LockDialog } from "../lock";
import { Button, type Column, Departments, ErrorNote, Icon, Page, Pill, Risk, Table, toneText, toneTint } from "../ui";

const route = getRouteApi("/shell/devices");

/** Các nhóm bấm được ở ô số liệu. Kết nối, khóa và rủi ro độc lập nên một máy có thể nằm trong nhiều nhóm. */
const groups = {
  online: { label: "Online", tone: "good", icon: "dot", test: (d: Device, now: number) => isOnline(d, now) },
  offline: { label: "Offline", tone: "dim", icon: "ring", test: (d: Device, now: number) => !isOnline(d, now) && !d.lost && !d.removed },
  locked: { label: "Đang khóa", tone: "critical", icon: "lock", test: (d: Device) => d.lock_state !== "UNLOCKED" },
  alert: { label: "Cảnh báo", tone: "serious", icon: "alert", test: (d: Device) => d.risk_score >= 60 },
  lost: { label: "Mất tín hiệu bất thường", tone: "warning", icon: "alert", test: (d: Device, now: number) => d.lost && !isOnline(d, now) },
} as const;
type Group = keyof typeof groups;
export const active = (d: Device) => d.enroll_state === "active";

export function Tiles({ fleet, current }: { fleet?: Device[]; current?: string }) {
  const now = useNow(5);
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
      {(Object.keys(groups) as Group[]).map((k) => {
        const g = groups[k];
        const n = fleet?.filter((d) => active(d) && g.test(d, now)).length;
        return (
          <Link key={k} to="/devices" search={current === k ? {} : { status: k }} aria-current={current === k ? "true" : undefined}
            className="panel flex items-start justify-between gap-2 p-4 text-ink no-underline! transition-colors last:max-md:col-span-2 hover:border-field aria-[current=true]:border-accent aria-[current=true]:bg-wash">
            <span className="min-w-0">
              <span className="block text-dim">{g.label}</span>
              <span className="mt-1 block font-display text-3xl font-semibold tabular-nums">{n?.toLocaleString("vi-VN") ?? "…"}</span>
            </span>
            <span className={`grid size-8 shrink-0 place-items-center rounded-md ${n ? `${toneTint[g.tone]} ${toneText[g.tone]}` : "bg-raised text-dim"}`}><Icon name={g.icon} /></span>
          </Link>
        );
      })}
    </div>
  );
}

const order: Status[] = ["isolated", "locked", "locking", "alert", "lost", "removed", "pending", "online", "offline", "retired"];
const risks: Record<string, [string, (n: number) => boolean]> = {
  critical: ["Nghiêm trọng, từ 85", (n) => n >= 85], high: ["Cao, từ 60", (n) => n >= 60], warning: ["Cảnh báo, từ 30", (n) => n >= 30],
};
const compare: Record<string, (a: Device, b: Device, now: number) => number> = {
  status: (a, b, now) => order.indexOf(status(a, now)) - order.indexOf(status(b, now)),
  host: (a, b) => nameOf(a).localeCompare(nameOf(b), "vi", { numeric: true }),
  owner: (a, b) => (a.owner_name ?? "").localeCompare(b.owner_name ?? "", "vi"),
  risk: (a, b) => a.risk_score - b.risk_score,
  seen: (a, b) => Date.parse(a.last_seen_at ?? "1970-01-01") - Date.parse(b.last_seen_at ?? "1970-01-01"),
};

export function Devices() {
  const me = useMe();
  const s = route.useSearch();
  const go = useNavigate({ from: "/devices" });
  const fleet = useFleet();
  const now = useNow(5);
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [locking, setLocking] = useState<Device[]>();
  const [approving, setApproving] = useState(false);
  const set = (patch: Partial<typeof s>) => go({ search: { ...s, ...patch }, replace: true });
  const q = useDeferredValue(s.q ?? "");
  const canLock = can.lock(me);
  const sort = s.sort ?? "status";
  const desc = sort.startsWith("-");
  const key = desc ? sort.slice(1) : sort;

  const rows = useMemo(() => {
    const w = words(q);
    const group = groups[s.status as Group];
    const by = compare[key] ?? compare.status!;
    return fleet.data
      ?.filter((d) => (s.status === "pending" ? d.enroll_state === "pending" : s.status === "retired" ? ["revoked", "retired"].includes(d.enroll_state) : !group || (active(d) && group.test(d, now)))
        && (!s.dept || d.department === s.dept) && (!s.risk || risks[s.risk]?.[1](d.risk_score)) && (!s.version || d.agent_version === s.version) && matches(d, w))
      .sort((a, b) => (desc ? -1 : 1) * by(a, b, now) || a.hostname.localeCompare(b.hostname, "vi", { numeric: true }));
  }, [fleet.data, q, s.status, s.dept, s.risk, s.version, key, desc, now]);

  const options = useMemo(() => {
    const uniq = (f: (d: Device) => string | null) => [...new Set(fleet.data?.map(f).filter((x): x is string => !!x))].sort((a, b) => plain(a).localeCompare(plain(b), "vi", { numeric: true }));
    return { dept: byDepartment(fleet.data), version: uniq((d) => d.agent_version) };
  }, [fleet.data]);
  const filtered = !!(s.q || s.status || s.dept || s.risk || s.version);
  const chosen = fleet.data?.filter((d) => picked.has(d.id) && active(d)) ?? [];
  const toggle = (id: string) => setPicked((p) => { const n = new Set(p); if (!n.delete(id)) n.add(id); return n; });
  const open = (d: Device) => go({ to: "/devices/$id", params: { id: d.id }, search: {} });

  const columns: Column<Device>[] = [
    ...(canLock ? [{ key: "pick", head: <span className="sr-only">Chọn</span>, width: "2.5rem", cell: (d: Device) => <input type="checkbox" className="align-middle" aria-label={"Chọn " + fullName(d)} disabled={!active(d)} checked={picked.has(d.id)} onClick={(e) => e.stopPropagation()} onChange={() => toggle(d.id)} /> }] : []),
    { key: "status", head: "Trạng thái", width: "9rem", sort: true, cell: (d) => <State d={d} now={now} /> },
    { key: "host", head: "Máy", width: "9.5rem", sort: true, cell: (d) => <Link to="/devices/$id" params={{ id: d.id }} search={{}} className="font-semibold text-ink" title={d.hostname} onClick={(e) => e.stopPropagation()}>{nameOf(d)}</Link> },
    { key: "owner", head: "Nhân viên", sort: true, cell: (d) => d.owner_name ?? <span className="text-dim">{d.logon_name || "Chưa gán"}</span> },
    { key: "dept", head: "Phòng ban", width: "6rem", cell: (d) => d.department ?? "—" },
    { key: "model", head: "Loại máy", cell: (d) => <span title={[machineName(d), specs(d)].filter(Boolean).join("\n")}>{machineName(d)}</span> },
    { key: "app", head: "Đang dùng", cell: (d) => (d.app && isOnline(d, now) ? appName(d.app) : "—") },
    { key: "risk", head: "Rủi ro", width: "6.5rem", sort: true, cell: (d) => <Risk score={d.risk_score} /> },
    { key: "seen", head: "Lần cuối", width: "6.5rem", sort: true, cell: (d) => ago(d.last_seen_at, now) },
    { key: "act", head: <span className="sr-only">Thao tác</span>, width: canLock ? "8.5rem" : "5.5rem", cell: (d) => (
      <span className="flex gap-1" onClick={(e) => e.stopPropagation()}>
        {can.investigate(me) && <Link to="/audit" search={{ device: d.id }} className="rounded px-2 py-1">Xem log</Link>}
        {canLock && active(d) && <button type="button" className="rounded px-2 py-1 text-critical hover:underline" onClick={() => setLocking([d])}>Khóa</button>}
      </span>
    ) },
  ];
  const empty = <>Không có máy nào khớp. {filtered && <Button className="ml-2" onClick={() => go({ search: {} })}>Xóa bộ lọc</Button>}</>;
  const select = (name: "dept" | "risk" | "version" | "status", label: string, all: [string, string][]) => (
    <select aria-label={label} className="field" value={s[name] ?? ""} onChange={(e) => set({ [name]: e.target.value })}>
      <option value="">{label}</option>
      {all.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
    </select>
  );
  return (
    <Page title="Thiết bị" note={canLock ? "Bấm vào một máy để xem trực tiếp, nhật ký và khóa máy." : can.investigate(me) ? "Bấm vào một máy để xem trực tiếp và nhật ký." : "Bấm vào một máy để xem tình trạng của nó."} tools={canLock && <Button onClick={() => setApproving(true)}>Duyệt khóa hàng loạt</Button>}>
      <Tiles fleet={fleet.data} current={s.status} />
      <Departments all={options.dept} value={s.dept} onChange={(dept) => set({ dept })} />
      <div className="flex flex-wrap items-center gap-2">
        <input type="search" className="field w-72 max-sm:w-full" aria-label="Tìm trong danh sách" placeholder="Tìm tên máy, nhân viên, hãng, IP" value={s.q ?? ""} onChange={(e) => set({ q: e.target.value })} />
        {select("status", "Trạng thái", [...(Object.keys(groups) as Group[]).map((k): [string, string] => [k, groups[k].label]), ["pending", "Chờ xác nhận"], ["retired", "Đã thu hồi"]])}
        {select("risk", "Rủi ro", Object.entries(risks).map(([k, [t]]) => [k, t]))}
        {select("version", "Phiên bản", options.version.map((v) => [v, v]))}
        {filtered && <Button kind="bare" onClick={() => go({ search: {} })}>Xóa bộ lọc</Button>}
        <span className="flex-1" />
        <div role="group" aria-label="Cách hiển thị" className="flex gap-1 rounded-md bg-raised p-1">
          {(["", "cards"] as const).map((v) => <button key={v} type="button" aria-pressed={(s.view ?? "") === v} className="rounded px-3 py-1 text-dim aria-pressed:bg-surface aria-pressed:font-semibold aria-pressed:text-ink aria-pressed:shadow-sm" onClick={() => set({ view: v })}>{v ? "Thẻ" : "Bảng"}</button>)}
        </div>
      </div>
      {s.view === "cards" ? <Cards rows={rows} now={now} error={fleet.error} retry={() => fleet.refetch()} empty={empty} />
        : <Table label="Thiết bị" rows={rows} columns={columns} id={(d) => d.id} onOpen={open} error={fleet.data ? undefined : fleet.error} retry={() => fleet.refetch()} empty={empty}
          sort={{ key, desc, set: (k) => set({ sort: k === key && !desc ? "-" + k : k }) }} />}
      <div className="flex flex-wrap items-center gap-3">
        {canLock && <span>Đã chọn {chosen.length} máy</span>}
        {chosen.length > 0 && <><Button kind="danger" onClick={() => setLocking(chosen)}>Khóa {chosen.length} máy</Button><Button kind="bare" onClick={() => setPicked(new Set())}>Bỏ chọn</Button></>}
        <span className="flex-1" />
        {rows && <span className="text-dim tabular-nums">{rows.length.toLocaleString("vi-VN")} / {fleet.data!.length.toLocaleString("vi-VN")} máy</span>}
      </div>
      {locking && <LockDialog devices={locking} onClose={() => { setLocking(undefined); setPicked(new Set()); }} />}
      {approving && <ApproveBulkDialog self={me.user_id} onClose={() => setApproving(false)} />}
    </Page>
  );
}

export function State({ d, now }: { d: Device; now: number }) {
  const s = statuses[status(d, now)];
  return <Pill tone={s.tone} icon={s.icon} title={statusDetail(d, now)}>{s.label}</Pill>;
}

const PAGE = 60;
function Cards({ rows, now, error, retry, empty }: { rows?: Device[]; now: number; error: unknown; retry: () => void; empty: React.ReactNode }) {
  const [shown, setShown] = useState(PAGE);
  if (!rows) return error ? <ErrorNote error={error} retry={retry} /> : <p className="text-dim">Đang tải…</p>;
  if (!rows.length) return <div className="panel py-12 text-center text-dim">{empty}</div>;
  return (
    <div className="min-h-0 flex-1 overflow-auto" onScroll={(e) => { const b = e.currentTarget; if (b.scrollHeight - b.scrollTop - b.clientHeight < 600) setShown((n) => (n < rows.length ? n + PAGE : n)); }}>
      <ul className="grid grid-cols-[repeat(auto-fill,minmax(15rem,1fr))] gap-3">
        {rows.slice(0, shown).map((d) => (
          <li key={d.id}>
            <Link to="/devices/$id" params={{ id: d.id }} search={{}} className="panel grid gap-1.5 p-4 text-ink no-underline! hover:border-field">
              <span className="flex items-center justify-between gap-2"><strong className="truncate text-base" title={d.hostname}>{nameOf(d)}</strong><State d={d} now={now} /></span>
              <span className="truncate">{d.owner_name ?? "Chưa gán"}</span>
              <span className="truncate text-dim">{d.app && isOnline(d, now) ? appName(d.app) : d.internal_ip ?? "—"}</span>
              <span className="mt-1 flex justify-between"><Risk score={d.risk_score} /><span className="text-dim">{ago(d.last_seen_at, now)}</span></span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

export const RiskBadge = ({ score }: { score: number }) => <Pill tone={riskTone(score)} icon={score >= 30 ? "alert" : "check"}>Rủi ro {score}/100</Pill>;
export const LockBadge = ({ d }: { d: Device }) => (
  d.lock_state === "UNLOCKED" ? <Pill tone={d.lock_pending ? "warning" : "dim"} icon={d.lock_pending ? "clock" : "check"}>{d.lock_pending ? "Chờ máy xác nhận khóa" : "Không khóa"}</Pill>
    : <Pill tone={d.lock_state === "HARD_ISOLATED" ? "critical" : "serious"} icon={d.lock_state === "HARD_ISOLATED" ? "ban" : "lock"}>{d.lock_state === "HARD_ISOLATED" ? "Đang cô lập" : "Đang khóa mềm"}</Pill>
);
