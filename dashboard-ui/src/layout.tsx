import { useQuery } from "@tanstack/react-query";
import { Link, Outlet, useLocation, useNavigate } from "@tanstack/react-router";
import { useEffect, useId, useMemo, useRef, useState } from "react";

import { Bell } from "./alerts";
import { type Device, api, type Me, meQuery, must } from "./lib/api";
import { matches, useFleet, useFleetUpdates, words } from "./lib/fleet";
import { plain, can, nameOf, roles, status, statuses, whose } from "./lib/labels";
import { useLiveState } from "./lib/live";
import { time, useNow } from "./lib/time";
import { Badge, Button, Dialog, ErrorNote, Icon, Pill } from "./ui";

export const useMe = () => useQuery(meQuery).data as Me;
export const useOverview = () => useQuery({ queryKey: ["overview"], queryFn: () => must(api.GET("/overview")), refetchInterval: 15_000 });

const nav = [
  { title: "Giám sát", items: [
    { to: "/", label: "Tổng quan", icon: "home", show: () => true },
    { to: "/devices", label: "Thiết bị", icon: "device", show: () => true },
    { to: "/incidents", label: "Sự cố", icon: "incident", show: can.investigate },
    { to: "/audit", label: "Nhật ký", icon: "log", show: can.investigate },
  ] },
  { title: "Quản trị", items: [
    { to: "/policy", label: "Luật và policy", icon: "rule", show: can.readPolicy },
    { to: "/enroll", label: "Máy và nhân viên", icon: "enroll", show: can.policy },
    { to: "/access", label: "Quyền truy cập", icon: "key", show: can.own },
    { to: "/admin-log", label: "Nhật ký quản trị", icon: "history", show: can.audit },
  ] },
] as const;

export function Layout() {
  const me = useQuery(meQuery);
  if (me.error) return <div className="mx-auto mt-24 max-w-md px-4"><ErrorNote error={me.error} retry={() => me.refetch()} /></div>;
  if (!me.data) return <div className="grid h-full place-content-center justify-items-center gap-3 text-dim"><img src="/icon.svg" alt="" className="size-10 animate-pulse" /><p>Đang mở phiên…</p></div>;
  return <Shell me={me.data} />;
}

function Shell({ me }: { me: Me }) {
  useFleetUpdates();
  const [search, setSearch] = useState(false);
  const [menu, setMenu] = useState(false);
  const overview = useOverview().data;
  const path = useLocation({ select: (l) => l.pathname });
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearch(true);
      }
    };
    addEventListener("keydown", key);
    return () => removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    setSearch(false);
    setMenu(false);
  }, [path]);
  return (
    <div className="grid h-full grid-cols-[minmax(0,1fr)] grid-rows-[auto_minmax(0,1fr)] lg:grid-cols-[14.5rem_minmax(0,1fr)]">
      <nav aria-label="Chính" className="row-span-2 hidden min-h-0 bg-side text-side-ink lg:block"><Menu me={me} /></nav>
      {menu && <Drawer onClose={() => setMenu(false)}><Menu me={me} /></Drawer>}
      <header className="flex h-14 items-center gap-2 border-b border-line bg-surface px-3 sm:gap-3 sm:px-5">
        <Button kind="bare" className="px-2! lg:hidden" aria-label="Mở menu" aria-haspopup="dialog" onClick={() => setMenu(true)}><Icon name="menu" className="size-5!" /></Button>
        <button type="button" onClick={() => setSearch(true)} className="field flex min-w-0 max-w-96 flex-1 items-center gap-2 text-dim">
          <Icon name="search" /><span className="min-w-0 flex-1 truncate text-left">Tìm máy, nhân viên, IP, serial</span><kbd className="hidden rounded border border-line px-1 font-sans sm:block">Ctrl K</kbd>
        </button>
        <span className="flex-1 max-sm:hidden" />
        {can.investigate(me) && !!overview && (
          <Link to="/incidents" className="hidden text-ink no-underline! md:block">
            {overview.open_critical > 0 ? <Pill tone="critical" icon="alert">{overview.open_critical} sự cố nghiêm trọng</Pill> : <Pill tone="good" icon="check">Không có sự cố nghiêm trọng</Pill>}
          </Link>
        )}
        <Bell me={me} />
        <Account me={me} />
      </header>
      <main className="flex min-h-0 min-w-0 flex-col">
        <Stale />
        <div className="min-h-0 flex-1 overflow-auto"><Outlet /></div>
      </main>
      {search && <Palette onClose={() => setSearch(false)} />}
    </div>
  );
}

function Menu({ me }: { me: Me }) {
  const overview = useOverview().data;
  const fleet = useFleet().data;
  const live = useLiveState();
  const counts: Record<string, [number, string]> = {
    "/incidents": [overview?.open_incidents ?? 0, "đang mở"],
    "/enroll": [fleet?.filter((d) => d.enroll_state === "pending").length ?? 0, "máy chờ xác nhận"],
  };
  return (
    <div className="flex h-full flex-col overflow-y-auto px-3 pb-3">
      <div className="flex h-14 shrink-0 items-center gap-2.5 px-2">
        <img src="/icon.svg" alt="" className="size-7" />
        <span className="leading-tight"><strong className="block font-display text-base">DLP</strong><span className="text-xs text-side-dim">Bảo vệ mã nguồn</span></span>
      </div>
      {nav.map((g) => {
        const items = g.items.filter((n) => n.show(me));
        return items.length > 0 && (
          <div key={g.title} className="mt-4">
            <p className="px-2.5 pb-1.5 text-xs text-side-dim">{g.title}</p>
            <ul className="grid gap-0.5">
              {items.map((n) => {
                const [count, unit] = counts[n.to] ?? [0, ""];
                return (
                  <li key={n.to} className="relative">
                    <Link to={n.to} activeOptions={{ exact: n.to === "/", includeSearch: false }}
                      className="flex h-9 items-center gap-2.5 rounded-md px-2.5 font-semibold text-side-dim no-underline! outline-side-ink! hover:bg-white/8 hover:text-side-ink aria-[current=page]:bg-white/14 aria-[current=page]:text-side-ink">
                      <Icon name={n.icon} />{n.label}
                    </Link>
                    {count > 0 && <span className="pointer-events-none absolute right-2 top-2 h-5 min-w-5 rounded-full bg-white/18 px-1.5 text-center text-xs/5 font-semibold tabular-nums">{count}<span className="sr-only"> {unit}</span></span>}
                  </li>
                );
              })}
            </ul>
          </div>
        );
      })}
      <p className="mt-auto flex items-center gap-2 px-2.5 pt-6 text-xs text-side-dim">
        <span className={`size-2 rounded-full ${live.connected ? "bg-[#4fcb62]" : "bg-bar-warning"}`} />{live.connected ? "Đang nhận dữ liệu trực tiếp" : "Đang nối tới máy chủ…"}
      </p>
    </div>
  );
}

/** Menu trên màn hình hẹp. Hộp thoại gốc lo việc giữ focus, phím Esc và chặn phần nền. */
function Drawer({ onClose, children }: { onClose: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog ref={ref} className="drawer" aria-label="Menu" onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => e.target === ref.current && onClose()}>
      <nav aria-label="Chính" className="h-full">{children}</nav>
      <button type="button" autoFocus aria-label="Đóng menu" onClick={onClose} className="absolute right-3 top-3 rounded-md p-2 outline-side-ink! hover:bg-white/10"><Icon name="x" /></button>
    </dialog>
  );
}

function Stale() {
  const live = useLiveState();
  const now = useNow();
  // Chờ hơn một giây để không nháy dải vàng mỗi lần chuyển mạng.
  if (live.connected || !live.stoppedAt || now - live.stoppedAt < 1200) return null;
  return (
    <div role="status" className="flex items-center gap-2 bg-bar-warning px-5 py-1.5 font-semibold text-black">
      <Icon name="alert" />Dữ liệu dừng lúc {time(live.stoppedAt)}, đang kết nối lại
    </div>
  );
}

/** Chữ cái đầu của tên gọi, đứng cuối trong tên tiếng Việt. */
const initial = (name: string) => name.replace(/\(.*/, "").trim().split(/\s+/).at(-1)?.[0]?.toUpperCase() ?? "?";

const themes = { auto: "Tự động", light: "Sáng", dark: "Tối" };
function Account({ me }: { me: Me }) {
  const id = useId();
  const [theme, setTheme] = useState(document.documentElement.dataset.theme ?? "auto");
  const [error, setError] = useState<unknown>();
  const change = (t: string) => {
    setTheme(t);
    if (t === "auto") {
      delete document.documentElement.dataset.theme;
      localStorage.removeItem("theme");
    } else {
      document.documentElement.dataset.theme = t;
      localStorage.setItem("theme", t);
    }
  };
  const logout = async () => {
    try {
      await must(api.POST("/logout"));
      location.assign("/signed-out");
    } catch (e) {
      setError(e);
    }
  };
  return (
    <>
      <button type="button" popoverTarget={id} className="flex items-center gap-2.5 rounded-md p-1 text-left hover:bg-raised sm:pr-2">
        <span aria-hidden="true" className="grid size-8 place-items-center rounded-full bg-accent-fill font-semibold text-white">{initial(me.display_name)}</span>
        <span className="leading-tight max-sm:sr-only"><span className="block font-semibold">{me.display_name}</span><span className="text-xs text-dim">{roles[me.role]}</span></span>
        <Icon name="down" className="text-dim max-sm:hidden" />
      </button>
      <div id={id} popover="auto" className="dropdown w-64">
        <div className="border-b border-line p-4"><p className="font-semibold">{me.display_name}</p><p className="text-dim">{roles[me.role]}{me.departments && `, phòng ${me.departments.join(", ")}`}</p></div>
        <div className="grid gap-4 p-4">
          <fieldset>
            <legend className="mb-1.5 text-dim">Giao diện</legend>
            <div className="segmented">
              {Object.entries(themes).map(([k, v]) => <label key={k}><input type="radio" name="theme" className="sr-only" checked={theme === k} onChange={() => change(k)} />{v}</label>)}
            </div>
          </fieldset>
          <ErrorNote error={error} />
          <Button onClick={logout}>Đăng xuất</Button>
        </div>
      </div>
    </>
  );
}

function Palette({ onClose }: { onClose: () => void }) {
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const id = useId();
  const fleet = useFleet().data;
  const now = useNow(5);
  const go = useNavigate();
  const found = useMemo(() => {
    const w = words(q);
    const named = (d: Device) => Number(w.every((x) => plain(`${d.label} ${d.hostname}`).includes(x))); // "0087" cũng khớp tài khoản nv0087 của máy khác
    return w.length && fleet ? fleet.filter((d) => matches(d, w)).sort((a, b) => named(b) - named(a)).slice(0, 12) : [];
  }, [q, fleet]);
  const open = (i: number) => {
    const d = found[i];
    if (!d) return;
    onClose();
    go({ to: "/devices/$id", params: { id: d.id } });
  };
  return (
    <Dialog title="Tìm thiết bị" onClose={onClose}>
      <input className="field w-full" role="combobox" aria-expanded={found.length > 0} aria-controls={id} aria-activedescendant={found[at] ? `${id}-${at}` : undefined} aria-label="Tên máy, nhân viên, IP hoặc serial"
        autoFocus placeholder="Tên máy, nhân viên, hãng máy, IP hoặc serial" value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setAt((a) => Math.max(0, Math.min(found.length - 1, a + (e.key === "ArrowDown" ? 1 : -1))));
          } else if (e.key === "Enter") open(at);
        }} />
      <ul id={id} role="listbox" aria-label="Kết quả" className="-mx-2">
        {found.map((d, i) => (
          <li key={d.id} id={`${id}-${i}`} role="option" aria-selected={i === at} onClick={() => open(i)} onPointerMove={() => setAt(i)}
            className="grid cursor-pointer grid-cols-[6rem_1fr_auto] items-center gap-2 rounded-md px-2 py-2 aria-selected:bg-wash sm:grid-cols-[7rem_1fr_7rem_8rem]">
            <strong>{nameOf(d)}</strong><span className="truncate">{whose(d)}</span><span className="text-dim max-sm:hidden">{d.internal_ip}</span>
            <Badge {...statuses[status(d, now)]}>{statuses[status(d, now)].label}</Badge>
          </li>
        ))}
      </ul>
      {!q && <p className="text-dim">Gõ không dấu cũng tìm được. Dùng phím mũi tên để chọn, Enter để mở.</p>}
      {q && found.length === 0 && <p className="text-dim">Không có máy nào khớp.</p>}
    </Dialog>
  );
}
