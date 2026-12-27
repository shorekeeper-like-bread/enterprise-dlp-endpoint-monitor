import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { api, type Device, must, queryClient, withStepUp } from "./lib/api";
import { byDepartment, olderRecords, useFleet } from "./lib/fleet";
import { fullName, isOnline, machineName, specs } from "./lib/labels";
import { ago, useNow } from "./lib/time";
import { Actions, Button, Dialog, ErrorNote, Facts, Notice, Reason, reasonOk, useSubmit } from "./ui";

const useEmployees = () => useQuery({ queryKey: ["employees"], queryFn: () => must(api.GET("/employees")) }).data?.items;

export interface Draft { account: string; name: string; department: string; acked: boolean }

/** Điền sẵn từ những gì máy tự đọc được: tài khoản Windows, tên hiển thị, phòng ban của mã cài. */
export function useDraft() {
  const people = useEmployees();
  const fleet = useFleet().data;
  return (d: Device): Draft => {
    const owner = people?.find((p) => p.id === d.owner_user_id);
    const before = d.logon_account ? undefined : people?.find((p) => p.id === olderRecords(d, fleet)[0]?.owner_user_id); // cài lại mà chưa ai đăng nhập
    const same = owner ?? before ?? people?.find((p) => d.logon_account && p.employee_code?.toLowerCase() === d.logon_account.toLowerCase());
    return {
      account: (owner ?? before)?.employee_code ?? d.logon_account, name: same?.display_name ?? d.logon_name,
      department: same?.department ?? d.department ?? "", acked: !!same?.notice_ack_at,
    };
  };
}

/** Tài khoản khác đang dùng máy đã giao cho một người. Chỉ so được khi nhân viên được nhận ra bằng tài khoản Windows. */
export const otherUser = (d: Device, w: Draft) => !!d.owner_user_id && w.account.includes("\\") && !!d.logon_account && w.account.toLowerCase() !== d.logon_account.toLowerCase();

/** Vì sao không xác nhận gộp máy này được, rỗng nếu được. Máy cũ còn sống thì server cũng từ chối. */
export const doubt = (d: Device, fleet: Device[] | undefined, now: number) => {
  const old = olderRecords(d, fleet);
  if (old.some((o) => isOnline(o, now))) return "Máy cũ cùng số serial vẫn đang gửi tín hiệu, nên đây có thể là hai máy khác nhau, hoặc có người khai số serial của máy khác. Nếu đúng là một máy, hãy cho máy cũ nghỉ trước.";
  if (old.some((o) => o.lock_state !== "UNLOCKED")) return "Máy cũ đang bị khóa. Xác nhận thì máy hoạt động lại bình thường, không còn bị khóa.";
  if (old.some((o) => o.enroll_state === "revoked")) return "Máy cũ đã bị thu hồi. Chỉ xác nhận nếu bạn đã kiểm tra máy này.";
  return old.some((o) => o.enroll_state === "pending" && o.created_at > d.created_at) ? "Có một máy khác cùng số serial cài sau máy này và cũng đang chờ. Kiểm tra máy nào là thật rồi chỉ xác nhận máy đó." : "";
};

export async function assign(d: Device, w: Draft, acked: boolean, rename: boolean) {
  await withStepUp(() => must(api.POST("/devices/{id}/assign", { params: { path: { id: d.id } }, body: { account: w.account, display_name: w.name, department: w.department, notice_acked: acked, rename } })));
}
export const reloadMachines = () => Promise.all([queryClient.invalidateQueries({ queryKey: ["devices"] }), queryClient.invalidateQueries({ queryKey: ["employees"] }), queryClient.invalidateQueries({ queryKey: ["install-codes"] })]);

export function DepartmentOptions({ id }: { id: string }) {
  const all = byDepartment(useFleet().data);
  return <datalist id={id}>{all.map(([d]) => <option key={d} value={d} />)}</datalist>;
}

/** Tên nhân viên dễ nhận hơn tên máy Windows tự đặt. */
export const NameAfter = ({ checked, onChange, many }: { checked: boolean; onChange: (v: boolean) => void; many?: boolean }) => (
  <label className="flex items-start gap-2"><input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} /><span>Đặt tên {many && "mỗi "}máy theo tên nhân viên</span></label>
);

export function RenameDialog({ device: d, onClose }: { device: Device; onClose: () => void }) {
  const [name, setName] = useState(d.label);
  const people = useEmployees();
  const list = useId();
  const person = d.owner_name ?? d.logon_name;
  const f = useSubmit(async () => {
    await must(api.POST("/devices/{id}/rename", { params: { path: { id: d.id } }, body: { label: name.trim() } }));
    await reloadMachines();
  }, onClose);
  return (
    <Dialog title={`Đổi tên ${d.hostname}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <label><span className="label">Tên hiển thị</span>
          <input className="field w-full" autoFocus maxLength={100} value={name} placeholder={d.hostname} list={list} autoComplete="off" onChange={(e) => setName(e.target.value)} />
          <span className="mt-1 block text-dim">Để trống thì dùng tên trong Windows là {d.hostname}. Đổi ở đây không đổi tên trên máy đó.</span></label>
        <datalist id={list}>{people?.map((p) => <option key={p.id} value={p.display_name} />)}</datalist>
        {person && person !== name && <Button className="justify-self-start" onClick={() => setName(person)}>Dùng tên nhân viên: {person}</Button>}
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy}>Lưu tên</Button></Actions>
      </form>
    </Dialog>
  );
}

/** Điều phải làm trước khi giám sát một người, theo quy định của hệ thống. */
export const Notified = ({ checked, onChange, many }: { checked: boolean; onChange: (v: boolean) => void; many?: boolean }) => (
  <label className="flex items-start gap-2"><input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
    <span>{many ? "Các nhân viên này" : "Nhân viên này"} đã được thông báo và ký nhận rằng máy công ty có giám sát</span></label>
);

export function AssignDialog({ device: d, onClose }: { device: Device; onClose: () => void }) {
  const draft = useDraft();
  const [w, setW] = useState(() => draft(d));
  const [acked, setAcked] = useState(false);
  const [removing, setRemoving] = useState(false);
  const list = useId();
  const pending = d.enroll_state === "pending";
  const fleet = useFleet().data;
  const now = useNow(5);
  const older = olderRecords(d, fleet);
  const why = doubt(d, fleet, now);
  const [rename, setRename] = useState(pending || (!!d.label && d.label === d.owner_name)); // máy đang mang tên người cũ thì đổi theo người mới
  const f = useSubmit(async () => {
    await assign(d, w, acked, rename);
    await reloadMachines();
  }, onClose);
  if (removing) return <RemoveDialog device={d} onClose={onClose} />;
  const [old] = older;
  const input = (k: "account" | "name" | "department", label: string, hint?: string) => (
    <label><span className="label">{label}</span>
      <input className="field w-full" required maxLength={100} value={w[k]} list={k === "department" ? list : undefined} autoComplete="off" onChange={(e) => setW({ ...w, [k]: e.target.value, ...(k === "account" && { acked: false }) })} />
      {hint && <span className="mt-1 block text-dim">{hint}</span>}</label>
  );
  return (
    <Dialog title={pending ? `Xác nhận máy ${fullName(d)}` : `Sửa ${fullName(d)}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <Facts items={[["Loại máy", machineName(d)], ["Cấu hình", specs(d) || "Chưa đọc được"], ["Serial", d.serial_number], ["Đang đăng nhập", [d.logon_name, d.logon_account].filter(Boolean).join(", ") || "Chưa có ai đăng nhập"]]} />
        {old && <Notice tone={why ? "warning" : "accent"}>
          Máy này đã có trong danh sách: {fullName(old)}, {old.last_seen_at ? `gửi tín hiệu lần cuối ${ago(old.last_seen_at, now)}` : "chưa gửi tín hiệu lần nào"}. {why || "Có thể máy vừa cài lại Windows."}{older.every((o) => !isOnline(o, now)) && " Xác nhận thì bản ghi cũ tự nghỉ, nhật ký cũ vẫn giữ."}
        </Notice>}
        {otherUser(d, w) && <Notice tone="warning" action={<Button onClick={() => setW({ ...w, account: d.logon_account, name: d.logon_name || w.name, acked: false })}>Dùng tài khoản này</Button>}>Người đang đăng nhập khác với nhân viên được ghi cho máy này.</Notice>}
        {input("account", "Tài khoản nhân viên", "Thường là tài khoản Windows. Cùng một tài khoản là cùng một nhân viên.")}
        {input("name", "Tên nhân viên")}
        {input("department", "Phòng ban")}
        <DepartmentOptions id={list} />
        <NameAfter checked={rename} onChange={setRename} />
        {!w.acked && <Notified checked={acked} onChange={setAcked} />}
        <ErrorNote error={f.error} />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button kind="bare" className="text-critical" onClick={() => setRemoving(true)}>{pending ? "Từ chối máy này…" : "Ngừng quản lý máy này…"}</Button>
          <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy || (!w.acked && !acked)}>{pending ? "Xác nhận" : "Lưu"}</Button></Actions>
        </div>
      </form>
    </Dialog>
  );
}

const ways = {
  revoke: ["Thu hồi", "Cắt kết nối ngay. Máy không gửi nhật ký và không nhận lệnh khóa nữa. Dùng khi máy bị mất hoặc nghi bị can thiệp."],
  retire: ["Cho nghỉ hẳn", "Như thu hồi, và máy này cài lại được từ đầu. Nhật ký cũ vẫn giữ. Dùng khi đổi hoặc thanh lý máy."],
} as const;
function RemoveDialog({ device: d, onClose }: { device: Device; onClose: () => void }) {
  const fleet = useFleet().data;
  // Máy lạ thì chặn hẳn. Trùng serial với máy đã có thì không: chặn serial đó là chặn luôn máy thật cài lại sau này.
  const [way, setWay] = useState<keyof typeof ways>(d.enroll_state === "pending" && !olderRecords(d, fleet).length ? "revoke" : "retire");
  const [reason, setReason] = useState("");
  const f = useSubmit(async () => {
    await withStepUp(() => must(api.POST(way === "revoke" ? "/devices/{id}/revoke" : "/devices/{id}/retire", { params: { path: { id: d.id } }, body: { reason: reason.trim() } })));
    await reloadMachines();
  }, onClose);
  return (
    <Dialog title={`Ngừng quản lý ${fullName(d)}`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <fieldset className="grid gap-2"><legend className="sr-only">Cách ngừng</legend>
          {(Object.keys(ways) as (keyof typeof ways)[]).filter((k) => k === "retire" || d.enroll_state !== "revoked").map((k) => (
            <label key={k} className="flex items-start gap-2 rounded-md border border-line p-3 has-checked:border-accent has-checked:bg-wash"><input type="radio" name="way" className="mt-0.5" checked={way === k} onChange={() => setWay(k)} /><span><strong className="block">{ways[k][0]}</strong><span className="text-dim">{ways[k][1]}</span></span></label>
          ))}
        </fieldset>
        <Reason value={reason} onChange={setReason} />
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="danger" disabled={f.busy || !reasonOk(reason)}>{ways[way][0]}</Button></Actions>
      </form>
    </Dialog>
  );
}
