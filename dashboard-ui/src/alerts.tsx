import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useId, useMemo, useRef, useState } from "react";

import { useOverview } from "./layout";
import { api, type Me, must } from "./lib/api";
import { useFleet, useNames } from "./lib/fleet";
import { can, eventName, isOnline, machineName, nameOf, type Tone } from "./lib/labels";
import { serverNow, short, useNow } from "./lib/time";
import { Button, Icon, toneText, toneTint } from "./ui";

interface Alert { id: string; at: string; tone: Tone; icon: string; title: string; text: string; to: "/" | "/enroll" | "/incidents/$id" | "/devices/$id"; target?: string }

export const openIncidents = { queryKey: ["incidents", "open"], queryFn: () => must(api.GET("/incidents", { params: { query: { status: "open" } } })), refetchInterval: 15_000 };

/** Mọi việc người này cần biết: bất thường trước, máy mới cài sau, trong mỗi nhóm thì mới nhất trước. undefined khi chưa tải đủ. */
function useAlerts(me: Me): Alert[] | undefined {
  const investigate = can.investigate(me);
  const overview = useOverview().data;
  const incidents = useQuery({ ...openIncidents, enabled: investigate }).data?.items;
  const fleet = useFleet().data;
  const names = useNames();
  const now = useNow(15);
  return useMemo(() => {
    if (!overview || !fleet || (investigate && !incidents)) return undefined;
    const all: Alert[] = [
      ...overview.alerts.map((a): Alert => ({ id: a.id, at: a.created_at, tone: "critical", icon: "alert", title: "Báo động toàn hệ thống", text: a.summary, to: "/" })),
      ...(incidents ?? []).map((i): Alert => ({ id: i.id, at: i.opened_at, tone: i.max_score >= 85 ? "critical" : "serious", icon: "incident", title: `${names(i.device_id, i.hostname)}: ${eventName(i.summary)}`, text: `${i.owner_name ?? "Chưa gán nhân viên"}, điểm rủi ro ${i.max_score}`, to: "/incidents/$id", target: i.id })),
    ];
    for (const d of fleet) {
      if (d.enroll_state === "pending" && can.policy(me)) all.push({ id: "new:" + d.id, at: d.created_at, tone: "accent", icon: "enroll", title: `Máy mới cài: ${d.hostname}`, text: [machineName(d), d.logon_name || d.logon_account].filter(Boolean).join(", "), to: "/enroll" });
      if (d.enroll_state === "active" && d.lost && !isOnline(d, now)) all.push({ id: `lost:${d.id}:${d.last_seen_at}`, at: d.last_seen_at ?? d.created_at, tone: "warning", icon: "alert", title: `${nameOf(d)} mất tín hiệu bất thường`, text: d.owner_name ?? "Chưa gán nhân viên", to: "/devices/$id", target: d.id });
      if (d.enroll_state === "active" && d.removed && !isOnline(d, now)) all.push({ id: `removed:${d.id}:${d.last_seen_at}`, at: d.last_seen_at ?? d.created_at, tone: "warning", icon: "x", title: `${nameOf(d)} đã bị gỡ phần mềm`, text: "Máy này không còn được giám sát.", to: "/devices/$id", target: d.id });
    }
    return all.sort((a, b) => Number(a.tone === "accent") - Number(b.tone === "accent") || Date.parse(b.at) - Date.parse(a.at));
  }, [overview, incidents, fleet, names, investigate, me, now]);
}

function read(key: string): Set<string> {
  try {
    return new Set(JSON.parse(localStorage.getItem(key) ?? "[]") as string[]);
  } catch {
    return new Set();
  }
}

const MAX_TOASTS = 3;
const canNotify = "Notification" in window;

export function Bell({ me }: { me: Me }) {
  const panel = useId();
  const button = useRef<HTMLButtonElement>(null);
  const key = "dlp-seen-" + me.user_id;
  const [seen, setSeen] = useState(() => read(key));
  const alerts = useAlerts(me);
  const known = useRef<Set<string>>(undefined);
  const [toasts, setToasts] = useState<Alert[]>([]);
  const [permission, setPermission] = useState(canNotify ? Notification.permission : "denied");
  const fresh = alerts?.filter((a) => !seen.has(a.id)) ?? [];

  useEffect(() => {
    if (!alerts) return;
    if (!known.current) {
      known.current = new Set(alerts.map((a) => a.id)); // đã có từ trước lúc mở trang thì chỉ đếm ở chuông
      return;
    }
    // Đang mở hộp thoại thì để lần cập nhật sau, vì phần nằm ngoài hộp thoại không bấm và không đọc được.
    if (document.querySelector("dialog[open]")) return;
    const added = alerts.filter((a) => !known.current!.has(a.id));
    if (!added.length) return;
    added.forEach((a) => known.current!.add(a.id));
    setToasts((old) => [...added, ...old].slice(0, MAX_TOASTS));
    if (permission === "granted" && document.hidden) for (const a of added.slice(0, MAX_TOASTS)) new Notification(a.title, { body: a.text, tag: a.id, icon: "/icon.svg" }).onclick = () => window.focus();
  }, [alerts, permission]);

  const markSeen = () => {
    const all = new Set(alerts?.map((a) => a.id)); // chỉ giữ id còn hiện, để danh sách không phình mãi
    localStorage.setItem(key, JSON.stringify([...all]));
    setSeen(all);
  };
  return (
    <>
      <button ref={button} type="button" popoverTarget={panel} aria-label={fresh.length ? `Cảnh báo, ${fresh.length} mục chưa xem` : "Cảnh báo"} className="relative grid size-9 shrink-0 place-items-center rounded-md hover:bg-raised">
        <Icon name="bell" className="size-5!" />
        {fresh.length > 0 && <span aria-hidden="true" className="absolute -right-0.5 -top-0.5 h-4.5 min-w-4.5 rounded-full bg-danger-fill px-1 text-center text-[0.6875rem]/4.5 font-semibold tabular-nums text-white">{fresh.length > 99 ? "99+" : fresh.length}</span>}
      </button>
      <div id={panel} popover="auto" role="dialog" aria-label="Cảnh báo" className="dropdown alerts" onToggle={(e) => e.newState === "closed" && markSeen()}>
        <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
          <h2 className="text-base font-semibold">Cảnh báo</h2>
          {canNotify && permission === "default" && <Button onClick={async () => setPermission(await Notification.requestPermission())}>Báo cả khi ẩn trang</Button>}
          {permission === "granted" && <span className="text-dim">Báo cả khi ẩn trang</span>}
        </div>
        {!alerts ? <p className="p-4 text-dim">Đang tải…</p> : !alerts.length ? <p className="p-4 text-dim">Không có gì bất thường.</p> : (
          <ul className="max-h-[min(28rem,70dvh)] overflow-y-auto p-2">
            {alerts.slice(0, 50).map((a) => <li key={a.id}><Item a={a} fresh={!seen.has(a.id)} onOpen={() => document.getElementById(panel)?.hidePopover()} /></li>)}
          </ul>
        )}
      </div>
      <Toasts toasts={toasts} close={(id) => setToasts((t) => t.filter((a) => a.id !== id))} back={button} />
    </>
  );
}

function Item({ a, fresh, onOpen }: { a: Alert; fresh?: boolean; onOpen: () => void }) {
  return (
    <Link to={a.to} params={{ id: a.target ?? "" }} search={{}} onClick={onOpen} className="flex min-w-0 flex-1 items-start gap-3 rounded-md p-2 text-ink no-underline! hover:bg-raised">
      <span className={`grid size-8 shrink-0 place-items-center rounded-md ${toneTint[a.tone]} ${toneText[a.tone]}`}><Icon name={a.icon} /></span>
      <span className="min-w-0 flex-1">
        <span className="block font-semibold break-words">{a.title}{fresh && <span className="ml-2 inline-block size-2 rounded-full bg-danger-fill align-middle"><span className="sr-only">chưa xem</span></span>}</span>
        <span className="block break-words text-dim">{a.text}</span>
        <time className="block text-xs text-dim">{short(Math.min(Date.parse(a.at), serverNow()))}</time>
      </span>
    </Link>
  );
}

/** Thông báo nổi ở góc màn hình, nằm yên tới khi bấm đóng. Nội dung luôn còn trong chuông. */
function Toasts({ toasts, close, back }: { toasts: Alert[]; close: (id: string) => void; back: React.RefObject<HTMLButtonElement | null> }) {
  const box = useRef<HTMLDivElement>(null);
  const spoken = useRef(new Set<string>());
  const [announce, setAnnounce] = useState("");
  useEffect(() => {
    const b = box.current!;
    if (toasts.length) b.showPopover();
    else b.hidePopover();
    const say = toasts.filter((a) => !spoken.current.has(a.id)).map((a) => `${a.title}. ${a.text}.`).join(" ");
    toasts.forEach((a) => spoken.current.add(a.id));
    if (!say) return;
    const doc = document as Document & { ariaNotify?: (text: string) => void };
    if (doc.ariaNotify) doc.ariaNotify(say);
    else setAnnounce(say);
  }, [toasts]);
  const dismiss = (id: string, from: HTMLElement) => {
    // Người dùng bàn phím không bị rơi focus về đầu trang.
    const next = [...box.current!.querySelectorAll<HTMLElement>("[data-close]")].find((b) => b !== from);
    (next ?? back.current)?.focus();
    close(id);
  };
  return (
    <>
      <p className="sr-only" aria-live="polite">{announce}</p>
      <div ref={box} popover="manual" role="region" aria-label="Cảnh báo mới" className="toasts">
        {toasts.map((a) => (
          <div key={a.id} className="toast">
            <Item a={a} onOpen={() => close(a.id)} />
            <button type="button" data-close aria-label={`Đóng: ${a.title}`} onClick={(e) => dismiss(a.id, e.currentTarget)} className="grid size-8 shrink-0 place-items-center rounded-md hover:bg-raised"><Icon name="x" /></button>
          </div>
        ))}
      </div>
    </>
  );
}
