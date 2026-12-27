import { useEffect, useRef, useState } from "react";

import { severities } from "./lib/labels";

interface Hour { hour: string; severity: number; events: number }
const seriesFill = ["fill-series", "fill-bar-warning", "fill-bar-serious", "fill-bar-critical"];
const seriesKey = ["bg-series", "bg-bar-warning", "bg-bar-serious", "bg-bar-critical"];

function nice(max: number) {
  const p = 10 ** Math.floor(Math.log10(Math.max(max, 1)));
  return ([2, 4, 6, 10].find((m) => m * p >= max) ?? 10) * p;
}

/** Vẽ theo bề ngang thật để chữ trên trục luôn đúng cỡ, kể cả màn hình hẹp. */
function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);
  useEffect(() => {
    if (!ref.current) return;
    const o = new ResizeObserver(([e]) => e && setWidth(Math.max(260, Math.round(e.contentRect.width))));
    o.observe(ref.current);
    return () => o.disconnect();
  }, []);
  return [ref, width] as const;
}

/** Cột theo giờ, 24 giờ gần nhất. `levels` là các mức độ xếp chồng từ dưới lên. */
export function Hourly({ title, rows, levels, now }: { title: string; rows: Hour[]; levels: number[]; now: number }) {
  const [at, setAt] = useState<number>();
  const [table, setTable] = useState(false);
  const [box, W] = useWidth();
  const base = Math.floor(now / 3_600_000) * 3_600_000;
  const hours = Array.from({ length: 24 }, (_, i) => {
    const t = base - (23 - i) * 3_600_000;
    return { t, values: levels.map((l) => rows.filter((r) => r.severity === l && Date.parse(r.hour) === t).reduce((a, r) => a + r.events, 0)) };
  });
  const total = (v: number[]) => v.reduce((a, b) => a + b, 0);
  const top = nice(Math.max(...hours.map((h) => total(h.values)), 4));
  const H = 190, L = 40, R = 14, B = 24, T = 8;
  const y = (v: number) => H - B - (v / top) * (H - B - T);
  const slot = (W - L - R) / 24;
  const step = W < 420 ? 6 : 4;
  const width = Math.min(24, slot * 0.68);
  const label = (t: number) => `${String(new Date(t).getHours()).padStart(2, "0")}:00`;
  const shown = at === undefined ? undefined : hours[at];
  return (
    <section className="panel min-w-0 p-4" aria-label={title}>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold">{title}</h2>
        <div className="flex flex-wrap items-center gap-3">
          {levels.length > 1 && levels.map((l) => (
            <span key={l} className="inline-flex items-center gap-1.5 text-dim"><span className={`size-2.5 rounded-sm ${seriesKey[l]}`} />{severities[l as 0]}</span>
          ))}
          <button type="button" className="text-accent hover:underline" onClick={() => setTable(!table)}>{table ? "Xem biểu đồ" : "Xem bảng"}</button>
        </div>
      </div>
      <div ref={box}>
      {table ? (
        <div className="max-h-48 overflow-auto">
          <table className="w-full tabular-nums">
            <thead><tr><th className="text-left">Giờ</th>{levels.map((l) => <th key={l} className="text-right">{levels.length > 1 ? severities[l as 0] : "Số sự kiện"}</th>)}</tr></thead>
            <tbody>{hours.map((h) => <tr key={h.t}><td>{label(h.t)}</td>{h.values.map((v, i) => <td key={i} className="text-right">{v.toLocaleString("vi-VN")}</td>)}</tr>)}</tbody>
          </table>
        </div>
      ) : (
        <div className="relative" onPointerLeave={() => setAt(undefined)}>
          <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="block max-w-full" role="group" aria-label={`${title}, 24 cột theo giờ`}>
            {[0, 0.5, 1].map((f) => (
              <g key={f}>
                <line x1={L} x2={W - R} y1={y(top * f)} y2={y(top * f)} className="stroke-line" />
                <text x={L - 6} y={y(top * f) + 4} textAnchor="end" className="fill-dim text-[12px] tabular-nums">{(top * f).toLocaleString("vi-VN")}</text>
              </g>
            ))}
            {hours.map((h, i) => {
              const x = L + i * slot + (slot - width) / 2;
              let sum = 0;
              const parts = h.values.map((v, j) => ({ v, level: levels[j]! })).filter((p) => p.v > 0);
              return (
                <g key={h.t} tabIndex={0} role="img" aria-label={`${label(h.t)}: ${h.values.map((v, j) => `${v} ${levels.length > 1 ? severities[levels[j] as 0] : "sự kiện"}`).join(", ")}`}
                  onPointerEnter={() => setAt(i)} onFocus={() => setAt(i)} onBlur={() => setAt(undefined)} className="outline-offset-0">
                  <rect x={L + i * slot} y={T} width={slot} height={H - B - T} className={at === i ? "fill-raised" : "fill-transparent"} />
                  {parts.map((p, j) => {
                    const y0 = y(sum) - (j ? 2 : 0);
                    sum += p.v;
                    const h0 = Math.max(y0 - y(sum), 1.5);
                    const r = j === parts.length - 1 ? Math.min(4, h0) : 0;
                    return <path key={p.level} className={seriesFill[p.level]} d={`M${x} ${y0}v${-(h0 - r)}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}v${h0 - r}z`} />;
                  })}
                  {i % step === step - 1 && <text x={x + width / 2} y={H - 6} textAnchor="middle" className="fill-dim text-[12px] tabular-nums">{label(h.t)}</text>}
                </g>
              );
            })}
          </svg>
          {shown && at !== undefined && (
            <div className="panel pointer-events-none absolute top-0 z-10 px-3 py-2 shadow-lg" style={at < 12 ? { left: `${((L + (at + 1) * slot) / W) * 100}%` } : { right: `${((W - L - at * slot) / W) * 100}%` }}>
              <div className="text-dim">{label(shown.t)}</div>
              {shown.values.map((v, j) => (
                <div key={j} className="flex items-center gap-2 whitespace-nowrap">
                  <span className={`h-0.5 w-3 ${seriesKey[levels[j]!]}`} /><strong className="tabular-nums">{v.toLocaleString("vi-VN")}</strong>
                  <span className="text-dim">{levels.length > 1 ? severities[levels[j] as 0] : "sự kiện"}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      </div>
    </section>
  );
}

/** Thanh ngang một màu, giá trị ở đầu thanh. */
export function Bars({ label, items }: { label: string; items: { name: string; value: number; text: string; title: string }[] }) {
  const max = Math.max(...items.map((i) => i.value), 1);
  return (
    <ul aria-label={label} className="grid gap-1">
      {items.map((i) => (
        <li key={i.name} title={i.title} className="grid grid-cols-[minmax(4rem,9rem)_1fr] items-center gap-2">
          <span className="truncate text-dim">{i.name}</span>
          <span className="flex items-center gap-2"><span className="h-3 rounded-r bg-series" style={{ width: `${(i.value / max) * 70}%`, minWidth: 2 }} /><span className="whitespace-nowrap tabular-nums">{i.text}</span></span>
        </li>
      ))}
    </ul>
  );
}
