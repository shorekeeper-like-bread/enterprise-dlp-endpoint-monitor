import { useQuery } from "@tanstack/react-query";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { type FormEvent, type ReactNode, useId, useState } from "react";

import { useMe } from "../layout";
import { api, type CurrentRule, must, type PolicySettings, queryClient, type Rule, withStepUp } from "../lib/api";
import { can, eventName, modes, site } from "../lib/labels";
import { dateTime } from "../lib/time";
import { Actions, Badge, Button, type Column, Dialog, ErrorNote, Facts, Notice, Page, Reason, reasonOk, Table, Tabs } from "../ui";

const useRules = () => useQuery({ queryKey: ["rules"], queryFn: () => must(api.GET("/rules")) });
const useBundles = () => useQuery({ queryKey: ["policy-bundles"], queryFn: () => must(api.GET("/policy-bundles")), refetchInterval: 15_000 });
const reload = () => Promise.all(["rules", "policy-bundles", "releases"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })));

const tabs = { rules: "Luật", settings: "Cấu hình", releases: "Phát hành", packages: "Bản cài agent" };
type Tab = keyof typeof tabs;

/** Luật sửa xong chỉ nằm trên máy chủ; máy trạm nhận khi có người phát hành gói mới. */
const unpublished = (r: CurrentRule) => r.version !== r.published_version && !(r.published_version === 0 && r.version === 1);

export function PolicyPage() {
  const tab = (useSearch({ strict: false }) as { tab?: Tab }).tab ?? "rules";
  const go = useNavigate();
  const edit = can.policy(useMe());
  const rules = useRules();
  const bundles = useBundles();
  const [open, setOpen] = useState<string>();
  const [draft, setDraft] = useState<PolicySettings>();
  const [publish, setPublish] = useState(false);
  const waiting = rules.data?.items.filter(unpublished).length ?? 0;
  const settings = draft ?? bundles.data?.settings;
  const rule = open === "new" ? blank : rules.data?.items.find((r) => r.rule_id === open);
  return (
    <Page title="Luật và policy" note="Hành vi nào bị coi là rủi ro và khi nào máy tự khóa." tools={edit && (
      <>
        {tab === "rules" && <Button onClick={() => setOpen("new")}>Thêm luật</Button>}
        <Button kind="primary" disabled={!settings} onClick={() => setPublish(true)}>Phát hành…</Button>
      </>
    )}>
      {(waiting > 0 || draft) && <Notice tone="warning">{[waiting > 0 && `${waiting} luật đã sửa`, draft && "cấu hình đã sửa"].filter(Boolean).join(" và ")} nhưng chưa phát hành, máy trạm vẫn chạy bản cũ.</Notice>}
      <Tabs flush label="Luật và policy" tabs={tabs} value={tab} onChange={(t) => go({ to: "/policy", search: t === "rules" ? {} : { tab: t } })} />
      <div role="tabpanel" aria-labelledby={"tab-" + tab} className="flex min-h-0 flex-1 flex-col">
        {tab === "rules" && <Table label="Luật" rows={rules.data?.items} columns={ruleColumns} id={(r) => r.rule_id} selected={open} onOpen={(r) => setOpen(r.rule_id)} error={rules.error} retry={() => rules.refetch()} empty="Chưa có luật nào." />}
        {tab === "settings" && (settings ? <Settings value={settings} edit={edit} dirty={!!draft} onChange={setDraft} /> : <ErrorNote error={bundles.error} retry={() => bundles.refetch()} />)}
        {tab === "releases" && <Releases edit={edit} />}
        {tab === "packages" && <Packages edit={edit} />}
      </div>
      {rule && <RuleDialog rule={rule} edit={edit} onClose={() => setOpen(undefined)} />}
      {publish && settings && <PublishDialog settings={settings} base={bundles.data!.version} waiting={waiting} onDone={() => setDraft(undefined)} onClose={() => setPublish(false)} />}
    </Page>
  );
}

const ruleColumns: Column<CurrentRule>[] = [
  { key: "id", head: "Mã", width: "8rem", cell: (r) => <button type="button" className="font-semibold text-accent">{r.rule_id}</button> },
  { key: "text", head: "Bắt điều gì", cell: (r) => <span title={r.message}>{r.message}</span> },
  { key: "mode", head: "Chế độ", width: "10rem", cell: (r) => <Badge tone={modes[r.mode].tone} icon={modes[r.mode].icon}>{modes[r.mode].label}</Badge> },
  { key: "base", head: "Điểm", width: "5rem", cell: (r) => <span className="tabular-nums">{r.base}</span> },
  { key: "stats", head: "Sự cố 14 ngày", width: "10rem", cell: (r) => (r.incidents ? `${r.incidents}, ${r.false_positive} báo giả` : "—") },
  { key: "state", head: "Trên máy trạm", width: "13rem", cell: (r) => (unpublished(r) ? <Badge tone="warning" icon="clock">Chưa phát hành</Badge> : `Bản ${r.version}`) },
];

const blank: CurrentRule = {
  rule_id: "", version: 0, mode: "observe", on: [], base: 20, confirmed_exfil: false, message: "",
  changed_at: "", trial_since: null, incidents: 0, false_positive: 0, blocker: "Luật mới phải chạy theo dõi 14 ngày trước.", published_mode: "", published_version: 0,
};

function useSubmit(run: () => Promise<unknown>, onClose: () => void) {
  const [error, setError] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await withStepUp(run);
      await reload();
      onClose();
    } catch (x) {
      setError(x);
      setBusy(false);
    }
  };
  return { submit, error, busy };
}

const Field = ({ label, hint, children }: { label: string; hint?: string; children: (id: string) => ReactNode }) => {
  const id = useId();
  return <div><label htmlFor={id} className="label">{label}</label>{children(id)}{hint && <p id={id + "h"} className="mt-1 text-dim">{hint}</p>}</div>;
};
// Danh sách mã, tên miền, đường dẫn: tự sửa chính tả sẽ làm sai dữ liệu.
const literal = { spellCheck: false, autoCorrect: "off", autoCapitalize: "none" } as const;

const pretty = (v: unknown) => (v === undefined ? "" : JSON.stringify(v, null, 2));
function JsonField({ label, value, onChange, disabled }: { label: string; value: string; onChange: (v: string) => void; disabled: boolean }) {
  const check = (el: HTMLTextAreaElement) => {
    try {
      const v: unknown = el.value.trim() ? JSON.parse(el.value) : {};
      el.setCustomValidity(typeof v === "object" && v !== null && !Array.isArray(v) ? "" : "Điều kiện phải là một object JSON.");
    } catch (e) {
      el.setCustomValidity("JSON chưa đúng: " + (e as Error).message);
    }
  };
  return (
    <Field label={label}>{(id) => (
      <textarea id={id} {...literal} className="field w-full font-mono" rows={Math.min(14, value.split("\n").length + 1)} value={value} disabled={disabled}
        onChange={(e) => { e.target.setCustomValidity(""); onChange(e.target.value); }} onBlur={(e) => { check(e.target); e.target.reportValidity(); }} />
    )}</Field>
  );
}

function RuleDialog({ rule, edit, onClose }: { rule: CurrentRule; edit: boolean; onClose: () => void }) {
  const isNew = rule.version === 0;
  const [r, setR] = useState<Rule>(() => ({ rule_id: rule.rule_id, version: rule.version, mode: rule.mode, on: rule.on, base: rule.base, confirmed_exfil: rule.confirmed_exfil, message: rule.message }));
  const [on, setOn] = useState(rule.on.join("\n"));
  const [when, setWhen] = useState(pretty(rule.when));
  const [unless, setUnless] = useState(pretty(rule.unless));
  const [reason, setReason] = useState("");
  const history = useQuery({ queryKey: ["rules", rule.rule_id, "history"], queryFn: () => must(api.GET("/rules/{id}", { params: { path: { id: rule.rule_id } } })), enabled: !isNew });
  const f = useSubmit(() => must(api.POST("/rules", {
    body: { rule: { ...r, on: lines(on), ...(when.trim() && { when: JSON.parse(when) }), ...(unless.trim() && { unless: JSON.parse(unless) }) }, reason: reason.trim() },
  })), onClose);
  const canEnforce = rule.mode === "enforce" || !rule.blocker;
  return (
    <Dialog title={isNew ? "Thêm luật" : `${rule.rule_id}, bản ${rule.version}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        {isNew && <Field label="Mã luật" hint="Dạng R-NHOM-01">{(id) => <input id={id} aria-describedby={id + "h"} {...literal} required pattern="R-[A-Z]{2,8}-[0-9]{2,3}" className="field w-full" value={r.rule_id} onChange={(e) => setR({ ...r, rule_id: e.target.value })} />}</Field>}
        <Field label="Bắt điều gì">{(id) => <input id={id} required minLength={5} maxLength={300} className="field w-full" disabled={!edit} value={r.message} onChange={(e) => setR({ ...r, message: e.target.value })} />}</Field>
        <fieldset disabled={!edit} className="grid gap-1.5">
          <legend className="label">Chế độ</legend>
          {(["off", "observe", "enforce"] as const).map((m) => (
            <label key={m} className="flex items-start gap-2">
              <input type="radio" name="mode" className="mt-1" checked={r.mode === m} disabled={m === "enforce" && !canEnforce} onChange={() => setR({ ...r, mode: m })} />
              <span><span className="font-semibold">{modes[m].label}.</span> {modes[m].text}{m === "enforce" && !canEnforce && <span className="block text-dim">{rule.blocker}</span>}</span>
            </label>
          ))}
        </fieldset>
        <Field label="Điểm mỗi lần khớp" hint="Từ 30 điểm là cảnh báo, 60 mở sự cố, 85 là nghiêm trọng. Kho được bảo vệ nhân 1,5.">{(id) => <input id={id} aria-describedby={id + "h"} type="number" min={1} max={100} required disabled={!edit} className="field w-24" value={r.base} onChange={(e) => setR({ ...r, base: e.target.valueAsNumber || 0 })} />}</Field>
        <label className="flex items-start gap-2"><input type="checkbox" className="mt-1" disabled={!edit} checked={r.confirmed_exfil} onChange={(e) => setR({ ...r, confirmed_exfil: e.target.checked })} /><span>Dữ liệu chắc chắn đã rời máy. Chỉ luật loại này mới một mình đủ căn cứ để tự khóa.</span></label>
        <details>
          <summary className="cursor-pointer font-semibold">Điều kiện khớp</summary>
          <div className="mt-3 grid gap-4">
            <Notice tone="accent">Đổi điều kiện thì luật phải chạy theo dõi lại 14 ngày.</Notice>
            <Field label="Loại sự kiện, mỗi dòng một loại" hint={lines(on).map(eventName).join(", ")}>{(id) => <textarea id={id} aria-describedby={id + "h"} {...literal} required rows={3} disabled={!edit} className="field w-full font-mono" value={on} onChange={(e) => setOn(e.target.value)} />}</Field>
            <JsonField label="Khớp khi" value={when} onChange={setWhen} disabled={!edit} />
            <JsonField label="Trừ khi" value={unless} onChange={setUnless} disabled={!edit} />
          </div>
        </details>
        {!isNew && (
          <details>
            <summary className="cursor-pointer font-semibold">Lịch sử</summary>
            <ErrorNote error={history.error} />
            <ul className="mt-2 grid gap-1">{history.data?.items.map((v) => <li key={v.version}>Bản {v.version}: {modes[v.mode as Rule["mode"]].label}, {v.definition.base} điểm <span className="text-dim">do {v.author} lúc {dateTime(v.created_at)}</span></li>)}</ul>
          </details>
        )}
        {edit && <Reason value={reason} onChange={setReason} />}
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>{edit ? "Hủy" : "Đóng"}</Button>{edit && <Button type="submit" kind="primary" disabled={f.busy || !reasonOk(reason)}>Lưu luật</Button>}</Actions>
      </form>
    </Dialog>
  );
}

const lines = (s: string) => s.split("\n").map((l) => l.trim()).filter(Boolean);
/** Giữ nguyên chữ đang gõ (kể cả dòng trống), chỉ tách danh sách khi báo ra ngoài. */
function Lines({ label, hint, value, onChange, disabled }: { label: string; hint?: string; value: string[]; onChange: (v: string[]) => void; disabled: boolean }) {
  const [text, setText] = useState(value.join("\n"));
  return (
    <Field label={`${label} (${value.length})`} hint={hint}>{(id) => (
      <textarea id={id} aria-describedby={hint && id + "h"} {...literal} className="field w-full font-mono" rows={Math.min(8, Math.max(3, value.length + 1))} disabled={disabled} value={text}
        onChange={(e) => { setText(e.target.value); onChange(lines(e.target.value)); }} />
    )}</Field>
  );
}

type Monitor = PolicySettings["monitor"];
const lists: [keyof Omit<Monitor, "web_categories">, string, string?][] = [
  ["git_remotes_allow", "Kho Git được phép", "Ví dụ github.com/ten-cong-ty, git.congty.vn. Mỗi dòng một mục."],
  ["transfer_hosts_allow", "Máy chủ được phép chép file tới", "Cho scp, sftp, rclone."],
  ["workspaces", "Thư mục làm việc", "File mã nguồn nằm ngoài các thư mục này được xem là đã bị chép ra."],
  ["protected_root_commits", "Kho được bảo vệ", "Mã commit đầu tiên của kho: git rev-list --max-parents=0 HEAD. Nhận ra kho kể cả khi đổi tên."],
  ["usb_allow_serials", "USB công ty, theo serial"],
  ["exfil_apps", "Ứng dụng chat và đồng bộ", "Tên file chạy, không có .exe."],
  ["remote_tools", "Phần mềm điều khiển từ xa"],
  ["sync_software", "Phần mềm đồng bộ đám mây"],
  ["managed_browsers", "Trình duyệt được quản lý"],
  ["other_browsers", "Trình duyệt ngoài quản lý"],
  ["private_apps", "Ứng dụng riêng tư", "Trình quản lý mật khẩu: không bao giờ ghi tiêu đề cửa sổ."],
];
const levels = { full_path: "Trang và đường dẫn", host_only: "Chỉ tên trang", category_only: "Chỉ loại trang" } as const;
const exceptionLists = { usb_allow_serials: "USB, theo serial", git_remotes_allow: "Kho Git", transfer_hosts_allow: "Máy chủ nhận file" } as const;

function Settings({ value: s, edit, dirty, onChange }: { value: PolicySettings; edit: boolean; dirty: boolean; onChange: (s?: PolicySettings) => void }) {
  const [round, setRound] = useState(0); // dựng lại các ô chữ khi bỏ thay đổi
  const set = (p: Partial<PolicySettings>) => onChange({ ...s, ...p });
  const monitor = (p: Partial<Monitor>) => set({ monitor: { ...s.monitor, ...p } });
  const isolation = (p: Partial<PolicySettings["isolation"]>) => set({ isolation: { ...s.isolation, ...p } });
  return (
    <div key={round} className="grid min-h-0 content-start gap-4 overflow-auto pt-1">
      {dirty && <div><Button onClick={() => { onChange(undefined); setRound(round + 1); }}>Bỏ thay đổi cấu hình</Button></div>}
      <section className="panel grid gap-4 p-4">
        <h2 className="font-semibold">Tự khóa và màn hình khóa</h2>
        <label className="flex items-start gap-2"><input type="checkbox" className="mt-1" disabled={!edit} checked={s.auto_lock.auto_lock} onChange={(e) => set({ auto_lock: { auto_lock: e.target.checked, auto_hard: e.target.checked && s.auto_lock.auto_hard } })} /><span><span className="font-semibold">Tự khóa mềm</span> khi điểm từ 85, có bằng chứng và mọi luật liên quan đều ở chế độ khóa máy.</span></label>
        <label className="flex items-start gap-2"><input type="checkbox" className="mt-1" disabled={!edit || !s.auto_lock.auto_lock} checked={s.auto_lock.auto_hard} onChange={(e) => set({ auto_lock: { ...s.auto_lock, auto_hard: e.target.checked } })} /><span><span className="font-semibold">Tự cô lập mạng</span> khi điểm từ 95 và dữ liệu chắc chắn đã rời máy.</span></label>
        <div className="grid gap-4 lg:grid-cols-2">
          <Field label="Liên hệ trên màn hình khóa">{(id) => <input id={id} maxLength={200} disabled={!edit} className="field w-full" value={s.isolation.contact} onChange={(e) => isolation({ contact: e.target.value })} />}</Field>
          <Field label="Lời nhắn khi tự khóa">{(id) => <input id={id} maxLength={300} disabled={!edit} className="field w-full" value={s.isolation.message} onChange={(e) => isolation({ message: e.target.value })} />}</Field>
          <Lines label="Mạng nội bộ còn vào được khi khóa mềm" hint="Dạng 10.0.0.0/8" value={s.isolation.internal_cidrs} disabled={!edit} onChange={(v) => isolation({ internal_cidrs: v })} />
          <Lines label="IP máy chủ DLP" hint="Khi cô lập không có DNS nên máy gọi thẳng các IP này." value={s.isolation.server_ips} disabled={!edit} onChange={(v) => isolation({ server_ips: v })} />
        </div>
      </section>
      <Exceptions items={s.exceptions} edit={edit} onChange={(exceptions) => set({ exceptions })} />
      <section className="panel grid gap-4 p-4 lg:grid-cols-2">
        <h2 className="font-semibold lg:col-span-2">Danh sách đối chiếu</h2>
        {lists.map(([k, label, hint]) => <Lines key={k} label={label} hint={hint} value={s.monitor[k]} disabled={!edit} onChange={(v) => monitor({ [k]: v })} />)}
      </section>
      <section className="panel grid gap-4 p-4 lg:grid-cols-2">
        <div className="lg:col-span-2"><h2 className="font-semibold">Nhóm trang web</h2><p className="text-dim">Trang nhạy cảm như ngân hàng, y tế chỉ được ghi loại trang, không ghi tên.</p></div>
        {s.monitor.web_categories.map((c, i) => {
          const change = (p: Partial<typeof c>) => monitor({ web_categories: s.monitor.web_categories.map((x, j) => (j === i ? { ...x, ...p } : x)) });
          return (
            <div key={c.name} className="grid content-start gap-2">
              <Lines label={site(c.name)} value={c.hosts} disabled={!edit} onChange={(hosts) => change({ hosts })} />
              <label className="flex items-center gap-2"><span className="text-dim">Ghi lại</span>
                <select className="field" disabled={!edit} value={c.detail_level ?? "full_path"} onChange={(e) => change({ detail_level: e.target.value as keyof typeof levels })}>{Object.entries(levels).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
              </label>
            </div>
          );
        })}
      </section>
    </div>
  );
}

type Exception = PolicySettings["exceptions"][number];
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
function Exceptions({ items, edit, onChange }: { items: Exception[]; edit: boolean; onChange: (e: Exception[]) => void }) {
  const [adding, setAdding] = useState(false);
  const [e, setE] = useState({ list: "usb_allow_serials" as Exception["list"], value: "", reason: "", until: day(30) });
  const add = (ev: FormEvent) => {
    ev.preventDefault();
    onChange([...items, { list: e.list, value: e.value.trim(), reason: e.reason.trim(), expires_at: new Date(e.until + "T23:59:59").toISOString() }]);
    setAdding(false);
  };
  return (
    <section className="panel grid gap-2 p-4">
      <div className="flex items-center justify-between"><h2 className="font-semibold">Ngoại lệ có thời hạn</h2>{edit && <Button onClick={() => setAdding(true)}>Thêm ngoại lệ</Button>}</div>
      {!items.length ? <p className="text-dim">Không có ngoại lệ nào. Mỗi ngoại lệ cần lý do và hết hạn trong 90 ngày.</p> : (
        <ul className="grid gap-1">{items.map((x, i) => (
          <li key={i} className="flex items-center gap-3 border-t border-line pt-1"><span className="min-w-0 flex-1 break-words"><span className="font-semibold">{x.value}</span> <span className="text-dim">{exceptionLists[x.list]}, tới {dateTime(x.expires_at)}.</span> {x.reason}</span>
            {edit && <Button onClick={() => onChange(items.filter((_, j) => j !== i))} aria-label={`Bỏ ngoại lệ ${x.value}`}>Bỏ</Button>}</li>
        ))}</ul>
      )}
      {adding && (
        <Dialog title="Thêm ngoại lệ" onClose={() => setAdding(false)}>
          <form className="grid gap-4" onSubmit={add}>
            <fieldset className="grid gap-1.5"><legend className="label">Loại</legend>{Object.entries(exceptionLists).map(([k, v]) => <label key={k} className="flex items-center gap-2"><input type="radio" name="list" checked={e.list === k} onChange={() => setE({ ...e, list: k as Exception["list"] })} />{v}</label>)}</fieldset>
            <Field label="Giá trị">{(id) => <input id={id} {...literal} required maxLength={300} className="field w-full" value={e.value} onChange={(ev) => setE({ ...e, value: ev.target.value })} />}</Field>
            <Field label="Dùng tới hết ngày">{(id) => <input id={id} type="date" required min={day(0)} max={day(89)} className="field" value={e.until} onChange={(ev) => setE({ ...e, until: ev.target.value })} />}</Field>
            <Reason value={e.reason} onChange={(reason) => setE({ ...e, reason })} />
            <Actions><Button onClick={() => setAdding(false)}>Hủy</Button><Button type="submit" kind="primary">Thêm</Button></Actions>
          </form>
        </Dialog>
      )}
    </section>
  );
}

const rollouts = [5, 25, 50, 100];
const Rollout = ({ value, onChange, stop }: { value: number; onChange: (n: number) => void; stop?: boolean }) => (
  <fieldset className="grid gap-1.5"><legend className="label">Máy nhận gói này</legend>
    {[...(stop ? [0] : []), ...rollouts].map((n) => <label key={n} className="flex items-center gap-2"><input type="radio" name="rollout" checked={value === n} onChange={() => onChange(n)} />{n === 0 ? "Dừng, không máy nào nhận thêm" : n === 100 ? "Toàn bộ máy" : `${n}% số máy, chọn cố định theo mã máy`}</label>)}
  </fieldset>
);

function PublishDialog({ settings, base, waiting, onDone, onClose }: { settings: PolicySettings; base: number; waiting: number; onDone: () => void; onClose: () => void }) {
  const [pct, setPct] = useState(5);
  const [reason, setReason] = useState("");
  const f = useSubmit(async () => {
    await must(api.POST("/policy-bundles", { body: { base_version: base, settings, rollout_pct: pct, reason: reason.trim() } }));
    onDone();
  }, onClose);
  return (
    <Dialog title={`Phát hành policy bản ${base + 1}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <Facts items={[["Luật đã sửa", String(waiting)], ["Tự khóa", settings.auto_lock.auto_lock ? (settings.auto_lock.auto_hard ? "Khóa mềm và cô lập mạng" : "Khóa mềm") : "Tắt"], ["Ngoại lệ", String(settings.exceptions.length)]]} />
        <Rollout value={pct} onChange={setPct} />
        {settings.auto_lock.auto_lock && <Notice tone="warning">Máy nhận gói này có thể tự khóa. Nếu một luật khóa quá nhiều máy trong 10 phút, hệ thống tự ngắt luật đó.</Notice>}
        <Reason value={reason} onChange={setReason} />
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy || !reasonOk(reason)}>Phát hành</Button></Actions>
      </form>
    </Dialog>
  );
}

function Releases({ edit }: { edit: boolean }) {
  const q = useBundles();
  type Row = NonNullable<typeof q.data>["items"][number];
  const [change, setChange] = useState<Row>();
  const columns: Column<Row>[] = [
    { key: "v", head: "Bản", width: "5rem", cell: (b) => b.version },
    { key: "at", head: "Lúc", width: "12rem", cell: (b) => dateTime(b.created_at) },
    { key: "who", head: "Người phát hành", cell: (b) => b.author },
    { key: "pct", head: "Phát hành cho", width: "9rem", cell: (b) => (b.rollout_pct ? `${b.rollout_pct}% số máy` : "Đã dừng") },
    { key: "n", head: "Máy đang dùng", width: "9rem", cell: (b) => b.devices.toLocaleString("vi-VN") },
    { key: "do", head: "Thao tác", width: "9rem", cell: (b) => edit && b.version === q.data?.version && <Button className="h-7!" onClick={() => setChange(b)}>Đổi tỷ lệ</Button> },
  ];
  return (
    <>
      <Table label="Các gói policy" rows={q.data?.items} columns={columns} id={(b) => String(b.version)} error={q.error} retry={() => q.refetch()} empty="Chưa phát hành gói nào. Máy trạm đang dùng bộ luật mặc định, chỉ theo dõi và không tự khóa." />
      {change && <RolloutDialog title={`Đổi tỷ lệ phát hành bản ${change.version}`} pct={change.rollout_pct} note="Máy đã nhận bản này sẽ giữ nó. Muốn quay lại nội dung cũ, hãy phát hành một bản mới."
        save={(rollout_pct, reason) => must(api.PATCH("/policy-bundles/{id}", { params: { path: { id: change.version } }, body: { rollout_pct, reason } }))} onClose={() => setChange(undefined)} />}
    </>
  );
}

/** Bản cài được ký ngoài server rồi đưa lên bằng dlpctl; ở đây chỉ mở rộng hoặc dừng. */
function Packages({ edit }: { edit: boolean }) {
  const q = useQuery({ queryKey: ["releases"], queryFn: () => must(api.GET("/releases")), refetchInterval: 15_000 });
  type Row = NonNullable<typeof q.data>["items"][number];
  const [change, setChange] = useState<Row>();
  const columns: Column<Row>[] = [
    { key: "v", head: "Bản", width: "5rem", cell: (r) => r.version },
    { key: "at", head: "Lúc", width: "12rem", cell: (r) => dateTime(r.created_at) },
    { key: "who", head: "Người đưa lên", cell: (r) => r.author },
    { key: "pct", head: "Phát hành cho", width: "9rem", cell: (r) => (r.rollout_pct ? `${r.rollout_pct}% số máy` : "Đã dừng") },
    { key: "n", head: "Máy đang dùng", width: "9rem", cell: (r) => r.devices.toLocaleString("vi-VN") },
    { key: "bad", head: "Máy cập nhật lỗi", width: "9rem", cell: (r) => (r.failed ? <Badge tone="serious" icon="alert">{r.failed.toLocaleString("vi-VN")}</Badge> : "0") },
    { key: "do", head: "Thao tác", width: "9rem", cell: (r) => edit && <Button className="h-7!" aria-label={`Đổi tỷ lệ bản cài ${r.version}`} onClick={() => setChange(r)}>Đổi tỷ lệ</Button> },
  ];
  return (
    <>
      <Table label="Các bản cài agent" rows={q.data?.items} columns={columns} id={(r) => r.version} error={q.error} retry={() => q.refetch()} empty="Chưa đưa bản cài nào lên. Ký và đưa lên bằng lệnh dlpctl sign-release, dlpctl publish-release." />
      {change && <RolloutDialog title={`Đổi tỷ lệ bản cài ${change.version}`} pct={change.rollout_pct} note="Máy đã cập nhật sẽ giữ bản này. Máy cập nhật lỗi tự quay lại bản cũ và thử lại sau 24 giờ."
        save={(rollout_pct, reason) => must(api.PATCH("/releases/{id}", { params: { path: { id: change.version } }, body: { rollout_pct, reason } }))} onClose={() => setChange(undefined)} />}
    </>
  );
}

function RolloutDialog({ title, note, pct: now, save, onClose }: { title: string; note: string; pct: number; save: (pct: number, reason: string) => Promise<unknown>; onClose: () => void }) {
  const [pct, setPct] = useState(now);
  const [reason, setReason] = useState("");
  const f = useSubmit(() => save(pct, reason.trim()), onClose);
  return (
    <Dialog title={title} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <Rollout value={pct} onChange={setPct} stop />
        <p className="text-dim">{note}</p>
        <Reason value={reason} onChange={setReason} />
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy || !reasonOk(reason)}>Đổi tỷ lệ</Button></Actions>
      </form>
    </Dialog>
  );
}
