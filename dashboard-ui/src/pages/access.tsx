import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api, must, withStepUp } from "../lib/api";
import { byDepartment, useFleet } from "../lib/fleet";
import { roles } from "../lib/labels";
import { ago, dateTime, useNow } from "../lib/time";
import { Actions, Button, Copy, Dialog, ErrorNote, Icon, Page, Pill, useSubmit } from "../ui";

const useAccess = () => useQuery({ queryKey: ["access"], queryFn: () => must(api.GET("/access")) });
type Account = NonNullable<ReturnType<typeof useAccess>["data"]>["accounts"][number];
type Machine = Account["machines"][number];
type Grant = "viewer" | "analyst" | "responder";

const grants: Record<Grant, string> = {
  viewer: "Thấy tình trạng máy, không đọc nhật ký.",
  analyst: "Đọc nhật ký, xem trực tiếp, xử lý sự cố.",
  responder: "Như trên, thêm khóa và mở khóa máy.",
};

export function Access() {
  const access = useAccess();
  const [dialog, setDialog] = useState<{ kind: "account"; account?: Account } | { kind: "machine"; account: Account } | { kind: "revoke"; account: Account; machine: Machine }>();
  const close = () => setDialog(undefined);
  const accounts = access.data?.accounts;
  return (
    <Page title="Quyền truy cập" note="Chỉ tài khoản và máy có tên ở đây mới mở được trang này. Máy khác chỉ thấy ô nhập mã." flow tools={<Button kind="primary" onClick={() => setDialog({ kind: "account" })}>Thêm người xem</Button>}>
      <ErrorNote error={access.error} retry={() => access.refetch()} />
      {!accounts && !access.error && <p className="text-dim">Đang tải…</p>}
      <ul className="grid grid-cols-[minmax(0,1fr)] gap-4 xl:grid-cols-2">
        {accounts?.map((a) => <li key={a.id}><Card a={a} edit={() => setDialog({ kind: "account", account: a })} add={() => setDialog({ kind: "machine", account: a })} revoke={(machine) => setDialog({ kind: "revoke", account: a, machine })} /></li>)}
      </ul>
      {accounts?.length === 1 && <p className="text-dim">Hiện chỉ mình bạn xem được. Khi cần cho trưởng phòng xem máy của phòng họ, bấm Thêm người xem.</p>}
      {dialog?.kind === "account" && <AccountDialog account={dialog.account} onClose={close} />}
      {dialog?.kind === "machine" && <MachineDialog account={dialog.account} onClose={close} />}
      {dialog?.kind === "revoke" && <RevokeDialog {...dialog} onClose={close} />}
    </Page>
  );
}

function Card({ a, edit, add, revoke }: { a: Account; edit: () => void; add: () => void; revoke: (m: Machine) => void }) {
  const now = useNow(30);
  const owner = a.role === "owner";
  const off = a.status !== "active";
  return (
    <section aria-label={a.display_name} className="panel flex h-full flex-col gap-3 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold">{a.display_name}</h2>
          <p className="break-all text-dim">{a.email ?? "Chưa có email"}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {off ? <Pill tone="critical" icon="ban">Đã khóa</Pill> : <Pill tone={owner ? "good" : "accent"} icon={owner ? "key" : "check"}>{roles[a.role]}</Pill>}
          {!owner && <Button onClick={edit}>Sửa</Button>}
        </div>
      </div>
      <p><span className="text-dim">Được xem: </span>{owner ? "mọi phòng ban" : a.departments.join(", ") || "chưa phòng ban nào"}</p>
      <div className="mt-auto border-t border-line pt-3">
        <div className="mb-1 flex items-center justify-between gap-2"><h3 className="font-semibold">Máy được mở trang này</h3><Button disabled={off} onClick={add}>Thêm máy</Button></div>
        {!a.machines.length ? <p className="text-dim">Chưa có máy nào, nên người này chưa vào được.</p> : (
          <ul>{a.machines.map((m) => (
            <li key={m.id} className="flex items-center gap-3 py-1.5">
              <Icon name="device" className="text-dim" />
              <span className="min-w-0 flex-1"><span className="block truncate">{m.name}</span><span className="block text-dim">{state(m, now)}</span></span>
              {m.current ? <Pill tone="good" icon="check">Máy này</Pill> : <Button aria-label={`Thu hồi ${m.name} của ${a.display_name}`} onClick={() => revoke(m)}>Thu hồi</Button>}
            </li>
          ))}</ul>
        )}
      </div>
    </section>
  );
}

function state(m: Machine, now: number) {
  if (m.activated_at) return m.last_used_at ? `Dùng lần cuối ${ago(m.last_used_at, now) === "vừa xong" ? "vừa xong" : ago(m.last_used_at, now) + " trước"}` : "Đã kích hoạt";
  return m.code_expires_at && Date.parse(m.code_expires_at) > now ? `Chưa nhập mã, mã hết hạn ${dateTime(m.code_expires_at)}` : "Mã đã hết hạn, hãy thu hồi rồi thêm lại";
}

function Code({ made, who, onClose }: { made: { code: string; expires_at: string }; who: string; onClose: () => void }) {
  return (
    <Dialog title={`Mã mở trang cho ${who}`} onClose={onClose}>
      <p>Gửi đường dẫn này cho {who} và nhờ mở trên đúng máy sẽ dùng. Mã gắn với trình duyệt mở nó đầu tiên.</p>
      <Copy label="Đường dẫn" text={`${location.origin}/?code=${made.code}`} />
      <Copy label="Hoặc nhập mã" text={made.code} />
      <p className="text-dim">Dùng được một lần, tới {dateTime(made.expires_at)}. Sau khi đóng hộp này sẽ không xem lại được mã.</p>
      <Actions><Button kind="primary" onClick={onClose}>Xong</Button></Actions>
    </Dialog>
  );
}

const newMachine = (id: string, name: string) => withStepUp(() => must(api.POST("/access/accounts/{id}/machines", { params: { path: { id } }, body: { name } })));

function AccountDialog({ account: a, onClose }: { account?: Account; onClose: () => void }) {
  const access = useAccess();
  const known = byDepartment(useFleet().data).map(([d]) => d);
  const [v, setV] = useState({ name: a?.display_name ?? "", email: a?.email ?? "", role: (a?.role ?? "viewer") as Grant, departments: a?.departments ?? [], machine: "", other: "" });
  const [id, setId] = useState(a?.id);
  const [made, setMade] = useState<{ code: string; expires_at: string }>();
  const off = a?.status === "disabled";
  const all = [...new Set([...(access.data?.departments ?? []), ...known, ...v.departments])];
  const departments = [...v.departments, ...(v.other.trim() ? [v.other.trim()] : [])];
  const patch = (body: { display_name?: string; role?: Grant; status?: "active" | "disabled"; departments?: string[] }) => withStepUp(() => must(api.PATCH("/access/accounts/{id}", { params: { path: { id: a!.id } }, body })));
  const save = useSubmit(async () => {
    if (a) await patch({ display_name: v.name, role: v.role, departments });
    else {
      // Tài khoản tạo rồi mà cấp mã lỗi thì bấm lại chỉ cấp mã.
      const user = id ?? (await withStepUp(() => must(api.POST("/access/accounts", { body: { display_name: v.name, email: v.email.trim(), role: v.role, departments } })))).id;
      setId(user);
      setMade(await newMachine(user, v.machine));
    }
    await access.refetch();
    if (a) onClose();
  });
  const toggle = useSubmit(async () => {
    await patch({ status: off ? "active" : "disabled" });
    await access.refetch();
  }, onClose);
  if (made) return <Code made={made} who={v.name} onClose={onClose} />;
  return (
    <Dialog title={a ? `Sửa ${a.display_name}` : "Thêm người xem"} onClose={onClose}>
      <form className="grid gap-4" onSubmit={save.submit}>
        <label><span className="label">Tên</span><input className="field w-full" required maxLength={100} autoComplete="off" value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></label>
        {!a && <label><span className="label">Email công ty dùng để đăng nhập</span><input type="email" className="field w-full" required maxLength={254} autoComplete="off" value={v.email} onChange={(e) => setV({ ...v, email: e.target.value })} /></label>}
        <fieldset><legend className="label">Được xem phòng ban nào</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {all.map((d) => <label key={d} className="flex items-center gap-2"><input type="checkbox" checked={v.departments.includes(d)} onChange={(e) => setV({ ...v, departments: e.target.checked ? [...v.departments, d] : v.departments.filter((x) => x !== d) })} />{d}</label>)}
          </div>
          <input aria-label="Phòng ban khác" className="field mt-2 w-64 max-w-full" maxLength={100} placeholder="Phòng ban khác, chưa có máy" autoComplete="off" value={v.other} onChange={(e) => setV({ ...v, other: e.target.value })} />
        </fieldset>
        <fieldset className="grid gap-2"><legend className="label">Được làm gì</legend>
          {(Object.keys(grants) as Grant[]).map((r) => (
            <label key={r} className="flex items-start gap-2 rounded-md border border-line p-3 has-checked:border-accent has-checked:bg-wash"><input type="radio" name="role" className="mt-0.5" checked={v.role === r} onChange={() => setV({ ...v, role: r })} /><span><strong className="block">{roles[r]}</strong><span className="text-dim">{grants[r]}</span></span></label>
          ))}
        </fieldset>
        {!a && <label><span className="label">Máy sẽ dùng</span><input className="field w-full" required maxLength={100} placeholder="Ví dụ: laptop của Hà" autoComplete="off" value={v.machine} onChange={(e) => setV({ ...v, machine: e.target.value })} /><span className="mt-1 block text-dim">Đặt tên để sau này biết máy nào mà thu hồi.</span></label>}
        <ErrorNote error={save.error ?? toggle.error} />
        <div className="flex flex-wrap items-center justify-between gap-2">
          {a ? <Button kind="bare" className={off ? "" : "text-critical"} disabled={toggle.busy} onClick={() => toggle.submit()}>{off ? "Mở lại tài khoản" : "Khóa tài khoản"}</Button> : <span />}
          <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={save.busy || !departments.length}>{a ? "Lưu" : "Thêm và lấy mã"}</Button></Actions>
        </div>
      </form>
    </Dialog>
  );
}

function MachineDialog({ account: a, onClose }: { account: Account; onClose: () => void }) {
  const access = useAccess();
  const [name, setName] = useState("");
  const [made, setMade] = useState<{ code: string; expires_at: string }>();
  const f = useSubmit(async () => {
    setMade(await newMachine(a.id, name));
    await access.refetch();
  });
  if (made) return <Code made={made} who={a.display_name} onClose={onClose} />;
  return (
    <Dialog title={`Thêm máy cho ${a.display_name}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <label><span className="label">Tên máy</span><input className="field w-full" required maxLength={100} placeholder="Ví dụ: máy bàn phòng họp" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} /></label>
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy}>Lấy mã</Button></Actions>
      </form>
    </Dialog>
  );
}

function RevokeDialog({ account: a, machine: m, onClose }: { account: Account; machine: Machine; onClose: () => void }) {
  const access = useAccess();
  const f = useSubmit(async () => {
    await withStepUp(() => must(api.POST("/access/machines/{id}/revoke", { params: { path: { id: m.id } } })));
    await access.refetch();
  }, onClose);
  return (
    <Dialog title={`Thu hồi ${m.name}`} onClose={onClose}>
      <p>{a.display_name} bị đăng xuất khỏi máy này ngay và không mở được trang quản lý trên đó nữa.</p>
      <ErrorNote error={f.error} />
      <Actions><Button onClick={onClose} autoFocus>Hủy</Button><Button kind="danger" disabled={f.busy} onClick={() => f.submit()}>Thu hồi</Button></Actions>
    </Dialog>
  );
}
