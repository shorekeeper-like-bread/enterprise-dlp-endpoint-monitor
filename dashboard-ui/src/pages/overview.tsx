import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { type ReactNode, useMemo, useState } from "react";

import { openIncidents } from "../alerts";
import { Bars, Hourly } from "../charts";
import { useMe, useOverview } from "../layout";
import { api, type Device, type Me, must } from "../lib/api";
import { useFleet } from "../lib/fleet";
import { can, isOnline, lockStates, nameOf, plain, type Tone, whose } from "../lib/labels";
import { ago, dateTime, useNow } from "../lib/time";
import { Button, ErrorNote, Icon, Notice, Page, Pill, Risk, toneText, toneTint } from "../ui";
import { active, Tiles } from "./devices";
import { IncidentTable } from "./incidents";

export function Overview() {
  const me = useMe();
  const overview = useOverview();
  const fleet = useFleet();
  const now = useNow(60);
  const investigate = can.investigate(me);
  const incidents = useQuery({ ...openIncidents, enabled: investigate });
  const o = overview.data;
  const [error, setError] = useState<unknown>();
  const ack = async (id: string) => {
    try {
      await must(api.POST("/fleet-alerts/{id}/ack", { params: { path: { id } } }));
      overview.refetch();
    } catch (e) {
      setError(e);
    }
  };
  return (
    <Page title="Tổng quan" note={me.departments ? `Máy của phòng ${me.departments.join(", ")}, tự cập nhật.` : "Tình trạng mọi máy công ty, tự cập nhật."} flow>
      <ErrorNote error={error ?? overview.error ?? fleet.error} retry={() => { overview.refetch(); fleet.refetch(); }} />
      {o?.alerts.map((a) => (
        <Notice key={a.id} tone="critical" action={can.ackAlert(me) && <Button onClick={() => ack(a.id)}>Đã nhận xử lý</Button>}>{a.summary} <span className="text-dim">{dateTime(a.created_at)}</span></Notice>
      ))}
      {!!o?.broken_chains && <Notice tone="critical">{o.broken_chains} chuỗi log có dấu hiệu bị sửa hoặc mất. Kiểm tra máy trong nhật ký, loại Agent.</Notice>}
      <Tiles fleet={fleet.data} />
      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 xl:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <Attention fleet={fleet.data} me={me} />
        <Departments fleet={fleet.data} />
      </div>
      {investigate && (
        <Section title="Sự cố đang mở" link={<Link to="/incidents">Xem tất cả sự cố</Link>} bare>
          <div className="flex flex-col [--table-min:0rem]" style={{ height: `${2.75 + 2.5 * Math.min(Math.max(incidents.data?.items.length ?? 3, 3), 8)}rem` }}><IncidentTable rows={incidents.data?.items} error={incidents.error} retry={() => incidents.refetch()} empty="Không có sự cố nào đang mở." /></div>
        </Section>
      )}
      {o && (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4 xl:grid-cols-2">
          <Hourly title="Sự kiện an ninh theo giờ" rows={sum(o.hourly)} levels={[0]} now={now} />
          <Hourly title="Cảnh báo theo giờ" rows={o.hourly} levels={[1, 2, 3]} now={now} />
        </div>
      )}
      <Versions fleet={fleet.data} />
    </Page>
  );
}

function Section({ title, link, bare, children }: { title: string; link?: ReactNode; bare?: boolean; children: ReactNode }) {
  return (
    <section aria-label={title} className={bare ? "grid grid-cols-[minmax(0,1fr)] gap-2" : "panel flex min-w-0 flex-col p-4"}>
      <div className={`flex items-center justify-between gap-3 ${bare ? "" : "mb-3"}`}><h2 className="text-base font-semibold">{title}</h2>{link}</div>
      {children}
    </section>
  );
}

interface Item { d: Device; tone: Tone; icon: string; text: string; rank: number }
/** Mỗi máy chỉ hiện một lần, với lý do nặng nhất. */
function why(d: Device, now: number): Item | undefined {
  const item = (rank: number, tone: Tone, icon: string, text: string) => ({ d, rank, tone, icon, text });
  if (!active(d)) return undefined;
  if (d.risk_score >= 60) return item(0, d.risk_score >= 85 ? "critical" : "serious", "alert", `Rủi ro ${d.risk_score}/100${d.lock_state === "UNLOCKED" ? "" : `, ${lockStates[d.lock_state].toLowerCase()}`}`);
  if (d.lock_pending) return item(1, "warning", "clock", "Đã gửi lệnh khóa, máy chưa xác nhận");
  if (d.lost && !isOnline(d, now)) return item(2, "warning", "alert", `Mất tín hiệu bất thường, thấy lần cuối ${ago(d.last_seen_at, now)} trước`);
  if (d.removed && !isOnline(d, now)) return item(2, "warning", "x", `Phần mềm đã bị gỡ khoảng ${ago(d.last_seen_at, now)} trước, máy không còn được giám sát`);
  if (d.lock_state !== "UNLOCKED") return item(3, "serious", "lock", `Đang ${lockStates[d.lock_state].toLowerCase()}, chưa mở lại`);
  return undefined;
}

const SHOWN = 6;
function Attention({ fleet, me }: { fleet?: Device[]; me: Me }) {
  const now = useNow(5);
  const items = useMemo(() => fleet?.map((d) => why(d, now)).filter((x): x is Item => !!x).sort((a, b) => a.rank - b.rank || b.d.risk_score - a.d.risk_score), [fleet, now]);
  const waiting = can.policy(me) ? (fleet?.filter((d) => d.enroll_state === "pending") ?? []) : [];
  return (
    <Section title="Cần xử lý" link={items && items.length > SHOWN && <Link to="/devices">Xem cả {items.length} máy</Link>}>
      {!items ? <p className="text-dim">Đang tải…</p> : !items.length && !waiting.length ? (
        <div className="grid flex-1 place-content-center justify-items-center gap-2 py-8 text-center"><Icon name="check" className="size-8! text-good" /><p className="font-semibold">Không có máy nào cần xử lý</p><p className="text-dim">Máy rủi ro cao, mất tín hiệu hoặc đang khóa sẽ hiện ở đây.</p></div>
      ) : (
        <ul className="-mx-2 grid grid-cols-[minmax(0,1fr)]">
          {items.slice(0, SHOWN).map(({ d, tone, icon, text }) => (
            <li key={d.id}>
              <Link to="/devices/$id" params={{ id: d.id }} search={{}} className="flex items-center gap-3 rounded-md px-2 py-2 text-ink no-underline! hover:bg-raised">
                <span className={`grid size-9 shrink-0 place-items-center rounded-md ${toneTint[tone]} ${toneText[tone]}`}><Icon name={icon} /></span>
                <span className="min-w-0 flex-1"><span className="block truncate"><strong>{nameOf(d)}</strong> {whose(d)}</span><span className="block truncate text-dim">{text}</span></span>
                <Icon name="next" className="text-dim" />
              </Link>
            </li>
          ))}
          {waiting.length > 0 && (
            <li>
              <Link to="/enroll" search={{ tab: "new" }} className="flex items-center gap-3 rounded-md px-2 py-2 text-ink no-underline! hover:bg-raised">
                <span className={`grid size-9 shrink-0 place-items-center rounded-md ${toneTint.accent} ${toneText.accent}`}><Icon name="enroll" /></span>
                <span className="min-w-0 flex-1"><strong className="block">{waiting.length.toLocaleString("vi-VN")} máy mới cài, chờ bạn xác nhận</strong><span className="block truncate text-dim">{waiting.map(nameOf).slice(0, 5).join(", ")}</span></span>
                <Icon name="next" className="text-dim" />
              </Link>
            </li>
          )}
        </ul>
      )}
    </Section>
  );
}

function Departments({ fleet }: { fleet?: Device[] }) {
  const now = useNow(5);
  const rows = useMemo(() => {
    const all = new Map<string, { name: string; total: number; online: number; risk: number }>();
    for (const d of fleet ?? []) {
      if (!active(d) || !d.department) continue;
      const r = all.get(d.department) ?? { name: d.department, total: 0, online: 0, risk: 0 };
      r.total++;
      if (isOnline(d, now)) r.online++;
      r.risk = Math.max(r.risk, d.risk_score);
      all.set(d.department, r);
    }
    return [...all.values()].sort((a, b) => b.risk - a.risk || plain(a.name).localeCompare(plain(b.name)));
  }, [fleet, now]);
  return (
    <Section title="Theo phòng ban">
      {!rows.length ? <p className="text-dim">{fleet ? "Chưa có máy nào gán phòng ban." : "Đang tải…"}</p> : (
        <table className="plain-table">
          <thead><tr><th scope="col">Phòng ban</th><th scope="col">Đang online</th><th scope="col">Rủi ro cao nhất</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.name}>
                <td><Link to="/devices" search={{ dept: r.name }} className="font-semibold text-ink">{r.name}</Link></td>
                <td className="tabular-nums">{r.online.toLocaleString("vi-VN")} / {r.total.toLocaleString("vi-VN")} máy</td>
                <td><Risk score={r.risk} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Section>
  );
}

function Versions({ fleet }: { fleet?: Device[] }) {
  const count = new Map<string, number>();
  for (const d of fleet ?? []) if (active(d)) count.set(d.agent_version, (count.get(d.agent_version) ?? 0) + 1);
  const rows = [...count].sort((a, b) => b[0].localeCompare(a[0], "en", { numeric: true }));
  if (!rows.length) return null;
  return (
    <Section title="Phiên bản agent" link={rows.length > 1 ? <Pill tone="warning" icon="clock">Chưa đồng bộ</Pill> : <Pill tone="good" icon="check">Mọi máy cùng một bản</Pill>}>
      <Bars label="Số máy theo phiên bản agent" items={rows.map(([v, n]) => ({ name: v, value: n, text: `${n.toLocaleString("vi-VN")} máy`, title: `Bản ${v}: ${n} máy` }))} />
    </Section>
  );
}

const sum = (rows: { hour: string; severity: number; events: number }[]) => rows.map((r) => ({ ...r, severity: 0 }));
