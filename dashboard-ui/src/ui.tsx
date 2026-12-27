import { useVirtualizer } from "@tanstack/react-virtual";
import { type ButtonHTMLAttributes, type KeyboardEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";

import type { AuditEvent } from "./lib/api";
import { riskTone, severities, severityTone, type Tone } from "./lib/labels";

const icons: Record<string, ReactNode> = {
  dot: <circle cx="8" cy="8" r="4.5" fill="currentColor" stroke="none" />,
  ring: <circle cx="8" cy="8" r="4" />,
  ban: <><circle cx="8" cy="8" r="6" /><path d="m4 4 8 8" /></>,
  lock: <><rect x="3.5" y="7" width="9" height="6.5" rx="1" /><path d="M5.500 7V5a2.500 2.500 0 0 1 5 0v2" /></>,
  clock: <><circle cx="8" cy="8" r="6" /><path d="M8 4.500V8l2.500 1.500" /></>,
  alert: <><path d="M8 2 1.500 13.500h13z" /><path d="M8 6.500v3M8 11.500v.1" /></>,
  check: <path d="m3 8.500 3.500 3.500L13 4.500" />,
  x: <path d="m4 4 8 8M12 4l-8 8" />,
  info: <><circle cx="8" cy="8" r="6" /><path d="M8 7.500V11M8 5v.1" /></>,
  search: <><circle cx="7" cy="7" r="4.500" /><path d="m10.500 10.500 3 3" /></>,
  up: <path d="m4 10 4-4 4 4" />,
  down: <path d="m4 6 4 4 4-4" />,
  next: <path d="m6 4 4 4-4 4" />,
  menu: <path d="M2.500 4.500h11M2.500 8h11M2.500 11.500h11" />,
  home: <><rect x="2" y="2" width="5" height="6.500" rx="1" /><rect x="9" y="2" width="5" height="3.500" rx="1" /><rect x="2" y="10.500" width="5" height="3.500" rx="1" /><rect x="9" y="7.500" width="5" height="6.500" rx="1" /></>,
  device: <><rect x="2" y="3" width="12" height="8" rx="1" /><path d="M6 13.500h4M8 11v2.500" /></>,
  incident: <><path d="M8 1.800 13.500 4v4c0 3.200-2.300 5.300-5.500 6.300C4.800 13.300 2.500 11.200 2.500 8V4z" /><path d="M8 5v3.500M8 11v.1" /></>,
  log: <path d="M5.500 4H14M5.500 8H14M5.500 12H14M2.300 4v.1M2.300 8v.1M2.300 12v.1" />,
  rule: <><path d="M2 4.500h6M12 4.500h2M2 11.500h2M8 11.500h6" /><circle cx="10" cy="4.500" r="2" /><circle cx="6" cy="11.500" r="2" /></>,
  enroll: <><circle cx="6.500" cy="5" r="2.700" /><path d="M1.800 13.500c.4-2.600 2.300-4 4.700-4s4.300 1.400 4.700 4M12.500 4.500v4M10.500 6.500h4" /></>,
  bell: <path d="M3.500 11.500h9c-1-1-1.300-2-1.300-4.500a3.200 3.200 0 0 0-6.400 0c0 2.500-.300 3.500-1.300 4.500zM6.800 13.800h2.400" />,
  pencil: <path d="m3 13 .7-3L10.500 3.200l2.300 2.300L6 12.300 3 13ZM9 4.700 11.300 7" />,
  key: <><circle cx="5" cy="11" r="2.700" /><path d="m7 9 6.200-6.200M10.500 5.500l2 2" /></>,
  history: <><rect x="3" y="2.800" width="10" height="11.400" rx="1.200" /><path d="M6 1.800h4v2H6zM5.500 7.500h5M5.500 10.500h3" /></>,
};
export const Icon = ({ name, className = "" }: { name: string; className?: string }) => (
  <svg viewBox="0 0 16 16" className={`size-4 shrink-0 ${className}`} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {icons[name]}
  </svg>
);

export const toneText: Record<Tone, string> = {
  dim: "text-dim", good: "text-good", warning: "text-warning", serious: "text-serious", critical: "text-critical", accent: "text-accent",
};

export const Badge = ({ tone, icon, children, title }: { tone: Tone; icon: string; children: ReactNode; title?: string }) => (
  <span className="inline-flex items-center gap-1.5 whitespace-nowrap align-middle" title={title}>
    <Icon name={icon} className={toneText[tone]} />
    {children}
  </span>
);

export const toneTint: Record<Tone, string> = {
  dim: "bg-tint-dim", good: "bg-tint-good", warning: "bg-tint-warning", serious: "bg-tint-serious", critical: "bg-tint-critical", accent: "bg-tint-accent",
};
/** Badge có nền, cho trạng thái chính của một dòng hoặc một máy. */
export const Pill = ({ tone, icon, children, title }: { tone: Tone; icon: string; children: ReactNode; title?: string }) => (
  <span className={`inline-flex h-6 items-center gap-1.5 whitespace-nowrap rounded-full pl-2 pr-2.5 align-middle ${toneTint[tone]}`} title={title}>
    <Icon name={icon} className={`size-3.5! ${toneText[tone]}`} />
    {children}
  </span>
);

export const Severity = ({ event }: { event: Pick<AuditEvent, "severity"> }) => (
  <Badge tone={severityTone[event.severity as 0] ?? "dim"} icon={event.severity ? "alert" : "info"}>{severities[event.severity as 0]}</Badge>
);

const riskFill: Record<Tone, string> = { dim: "bg-field", good: "bg-good", warning: "bg-bar-warning", serious: "bg-bar-serious", critical: "bg-bar-critical", accent: "bg-series" };
export const Risk = ({ score }: { score: number }) => (
  <span className="inline-flex items-center gap-2 align-middle tabular-nums">
    <span className="h-1.5 w-12 overflow-hidden rounded-full bg-raised" aria-hidden="true">
      <span className={`block h-full rounded-full ${riskFill[riskTone(score)]}`} style={{ width: `${score}%` }} />
    </span>
    {score}
  </span>
);

const buttons = {
  primary: "bg-accent-fill text-white hover:brightness-110",
  danger: "bg-danger-fill text-white hover:brightness-110",
  plain: "border border-field bg-surface hover:bg-raised",
  bare: "hover:bg-raised",
};
export function Button({ kind = "plain", className = "", ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof buttons }) {
  return <button type="button" className={`inline-flex h-9 items-center justify-center gap-1.5 whitespace-nowrap rounded-md px-3.5 font-semibold disabled:opacity-50 ${buttons[kind]} ${className}`} {...rest} />;
}

export function Notice({ tone, children, action }: { tone: Tone; children: ReactNode; action?: ReactNode }) {
  return (
    <div role={tone === "critical" ? "alert" : "status"} className={`flex items-start gap-2 rounded-lg border border-line px-3 py-2.5 ${toneTint[tone]}`}>
      <Icon name={tone === "good" ? "check" : tone === "dim" || tone === "accent" ? "info" : "alert"} className={`mt-0.5 ${toneText[tone]}`} />
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  );
}
export const ErrorNote = ({ error, retry }: { error: unknown; retry?: () => void }) =>
  error ? <Notice tone="critical" action={retry && <Button onClick={retry}>Thử lại</Button>}>{error instanceof Error ? error.message : String(error)}</Notice> : null;

/** Hộp thoại modal gốc của trình duyệt: focus, Esc và nền mờ do trình duyệt lo. */
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current!;
    d.showModal();
    return () => d.close();
  }, []);
  return (
    <dialog ref={ref} className="modal" aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }}>
      <div className="grid gap-4 p-5">
        <h2 id={id} className="font-display text-lg font-semibold">{title}</h2>
        {children}
      </div>
    </dialog>
  );
}
/** Gọi API từ một form: giữ lỗi để hiện ngay trong form và chặn bấm hai lần. */
export function useSubmit(run: () => Promise<unknown>, done: () => void = () => {}) {
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const submit = async (e?: { preventDefault: () => void }) => {
    e?.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await run();
      done();
    } catch (x) {
      setError(x);
    }
    setBusy(false);
  };
  return { submit, error, busy };
}

/** Chữ cần chép nguyên văn sang chỗ khác. */
export function Copy({ label, text }: { label: string; text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div>
      <p className="label">{label}</p>
      <div className="flex items-start gap-2">
        <output aria-label={label} className="min-w-0 flex-1 break-all rounded-md border border-line bg-raised px-3 py-2 font-mono">{text}</output>
        <Button aria-label={`Chép ${label.toLowerCase()}`} onClick={async () => { await navigator.clipboard.writeText(text); setDone(true); }}>{done ? <><Icon name="check" />Đã chép</> : "Chép"}</Button>
      </div>
    </div>
  );
}

/** Lọc theo phòng ban bằng một lần bấm. */
export function Departments({ all, value, onChange }: { all: [string, number][]; value?: string; onChange: (d: string) => void }) {
  if (all.length < 2) return null;
  const total = all.reduce((n, [, c]) => n + c, 0);
  return (
    <div role="group" aria-label="Phòng ban" className="flex flex-wrap gap-1.5">
      {([["", total], ...all] as [string, number][]).map(([d, n]) => (
        <button key={d} type="button" aria-pressed={(value ?? "") === d} onClick={() => onChange(d)} className="flex h-8 items-center gap-1.5 rounded-full border border-line bg-surface px-3 hover:border-field aria-pressed:border-accent aria-pressed:bg-wash aria-pressed:font-semibold">
          {d || "Mọi phòng ban"}<span className="font-normal tabular-nums text-dim">{n.toLocaleString("vi-VN")}</span>
        </button>
      ))}
    </div>
  );
}
export const Actions = ({ children }: { children: ReactNode }) => <div className="flex justify-end gap-2">{children}</div>;

export const MIN_REASON = 10;
export const reasonOk = (s: string) => s.trim().length >= MIN_REASON;
export function Reason({ value, onChange, label = "Lý do", hint = "Tối thiểu 10 ký tự, được ghi vào nhật ký quản trị." }: { value: string; onChange: (v: string) => void; label?: string; hint?: string }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="label">{label}</label>
      <textarea id={id} aria-describedby={id + "h"} className="field w-full" rows={2} required minLength={MIN_REASON} maxLength={900} value={value} onChange={(e) => onChange(e.target.value)} />
      <p id={id + "h"} className="mt-1 text-dim">{hint}</p>
    </div>
  );
}

/** Tab đổi URL và tải dữ liệu nên mũi tên chỉ chuyển focus, Enter hoặc bấm mới mở. */
export function Tabs<K extends string>({ label, tabs, value, onChange, flush }: { flush?: boolean; label: string; tabs: Record<K, string>; value: K; onChange: (k: K) => void }) {
  const keys = Object.keys(tabs) as K[];
  const move = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = { ArrowRight: 1, ArrowLeft: -1, Home: -Infinity, End: Infinity }[e.key];
    if (step === undefined) return;
    e.preventDefault();
    const all = [...e.currentTarget.querySelectorAll<HTMLElement>("[role=tab]")];
    const at = all.indexOf(document.activeElement as HTMLElement);
    all[Number.isFinite(step) ? (at + step + all.length) % all.length : step > 0 ? all.length - 1 : 0]?.focus();
  };
  return (
    <div role="tablist" aria-label={label} onKeyDown={move} className={`flex gap-1 overflow-x-auto border-b border-line ${flush ? "" : "px-3 sm:px-5"}`}>
      {keys.map((k) => (
        <button key={k} type="button" role="tab" id={"tab-" + k} aria-selected={k === value} tabIndex={k === value ? 0 : -1} onClick={() => onChange(k)}
          className={`flex-none px-3 py-2.5 font-semibold ${k === value ? "text-ink" : "text-dim hover:text-ink"}`}>
          {tabs[k]}
        </button>
      ))}
    </div>
  );
}

export interface Column<T> {
  key: string;
  head: ReactNode;
  width?: string;
  cell: (row: T) => ReactNode;
  sort?: boolean;
}

interface TableProps<T> {
  label: string;
  rows: T[] | undefined;
  columns: Column<T>[];
  id: (row: T) => string;
  selected?: string;
  onOpen?: (row: T) => void;
  error?: unknown;
  retry?: () => void;
  empty: ReactNode;
  more?: { has: boolean; busy: boolean; load: () => void };
  sort?: { key: string; desc: boolean; set: (key: string) => void };
}

/** Bảng cuộn ảo: chỉ vẽ dòng đang nhìn thấy, vẫn là <table> thật cho trình đọc màn hình. */
export function Table<T>({ label, rows, columns, id, selected, onOpen, error, retry, empty, more, sort }: TableProps<T>) {
  const box = useRef<HTMLDivElement>(null);
  const v = useVirtualizer({ count: rows?.length ?? 0, getScrollElement: () => box.current, estimateSize: () => 40, overscan: 12, getItemKey: (i) => id(rows![i]!) });
  const items = v.getVirtualItems();
  const last = items.at(-1)?.index ?? 0;
  const count = rows?.length ?? 0;
  useEffect(() => {
    if (more?.has && !more.busy && !error && count > 0 && last >= count - 15) more.load();
  }, [more, last, count, error]);
  const before = items[0]?.start ?? 0;
  const after = v.getTotalSize() - (items.at(-1)?.end ?? 0);
  const span = columns.length;
  // Màn hình hẹp thì cuộn ngang thay vì ép cột chồng lên nhau. Mọi `width` đều tính bằng rem.
  const width = columns.reduce((a, c) => a + (c.width ? parseFloat(c.width) : 7), 0);
  return (
    <div ref={box} className="panel min-h-(--table-min,16rem) min-w-0 flex-1 overflow-auto" tabIndex={-1}>
      <table style={{ minWidth: `${width}rem` }} className="w-full table-fixed border-separate border-spacing-0" aria-label={label} aria-rowcount={more?.has ? -1 : count + 1} aria-busy={!rows && !error}>
        <colgroup>{columns.map((c) => <col key={c.key} style={{ width: c.width }} />)}</colgroup>
        <thead className="sticky top-0 z-10 bg-surface">
          <tr aria-rowindex={1}>
            {columns.map((c) => (
              <th key={c.key} scope="col" className="h-10 border-b border-line px-3 text-left text-dim" aria-sort={sort?.key === c.key ? (sort.desc ? "descending" : "ascending") : undefined}>
                {c.sort && sort ? (
                  <button type="button" className="-mx-1 inline-flex items-center gap-1 rounded px-1 hover:text-ink" onClick={() => sort.set(c.key)}>
                    {c.head}
                    <Icon name={sort.desc ? "down" : "up"} className={sort.key === c.key ? "" : "invisible"} />
                  </button>
                ) : c.head}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {!rows && !error && Array.from({ length: 12 }, (_, i) => (
            <tr key={i} aria-hidden="true">{columns.map((c) => <td key={c.key} className="h-10 border-b border-line px-3"><div className="h-3 w-3/4 animate-pulse rounded bg-raised" /></td>)}</tr>
          ))}
          {!!error && <tr><td colSpan={span} className="p-4"><ErrorNote error={error} retry={retry} /></td></tr>}
          {rows && !error && count === 0 && <tr><td colSpan={span} className="px-4 py-12 text-center text-dim">{empty}</td></tr>}
          {before > 0 && <tr aria-hidden="true"><td colSpan={span} style={{ height: before }} /></tr>}
          {items.map((item) => {
            const row = rows![item.index]!;
            const key = id(row);
            return (
              <tr key={key} aria-rowindex={item.index + 2} data-open={key === selected || undefined} onClick={onOpen && (() => { if (!getSelection()?.toString()) onOpen(row); })}
                className={`${onOpen ? "cursor-pointer" : ""} hover:bg-raised data-open:bg-wash`}>
                {columns.map((c) => <td key={c.key} className="h-10 truncate border-b border-line px-3">{c.cell(row)}</td>)}
              </tr>
            );
          })}
          {after > 0 && <tr aria-hidden="true"><td colSpan={span} style={{ height: after }} /></tr>}
        </tbody>
      </table>
    </div>
  );
}

/** `flow`: trang dài cuộn cả trang. Mặc định trang cao vừa màn hình và bảng bên trong tự cuộn. */
export function Page({ title, note, tools, flow, children }: { title: string; note?: string; tools?: ReactNode; flow?: boolean; children: ReactNode }) {
  useTitle(title);
  return (
    <div className={`flex flex-col gap-4 p-3 sm:p-5 ${flow ? "min-h-full" : "h-full"}`}>
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold">{title}</h1>
          {note && <p className="mt-0.5 text-dim">{note}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">{tools}</div>
      </div>
      {children}
    </div>
  );
}
export function useTitle(title: string) {
  useEffect(() => { document.title = `${title} · DLP`; }, [title]);
}

export const Facts = ({ items }: { items: [string, ReactNode][] }) => (
  <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5">
    {items.map(([k, v]) => (
      <div key={k} className="contents">
        <dt className="text-dim">{k}</dt>
        <dd className="min-w-0 break-words">{v}</dd>
      </div>
    ))}
  </dl>
);
