import { useEffect, useId, useState } from "react";

import { reloadMachines } from "./assign";
import { api, type Device, must, withStepUp } from "./lib/api";
import { isOnline, nameOf } from "./lib/labels";
import { dateTime, useNow } from "./lib/time";
import { Actions, Button, Copy, Dialog, ErrorNote, Notice, Reason, reasonOk, useSubmit } from "./ui";

/** Nút "Cho phép gỡ" của một máy. `allowed`: máy tự báo đang giữ quyền gỡ, khác với việc chủ đã bật. */
export function Removal({ d, allowed, known, refresh }: { d: Device; allowed: boolean; known: boolean; refresh: () => void }) {
  const now = useNow();
  const id = useId();
  const [dialog, setDialog] = useState<"allow" | "offline">();
  const on = !!d.removable_until && Date.parse(d.removable_until) > now;
  const online = isOnline(d, now);
  const forbid = useSubmit(async () => {
    await must(api.DELETE("/devices/{id}/uninstall-permission", { params: { path: { id: d.id } } }));
    await reloadMachines();
  });
  const waiting = known && online && on !== allowed;
  useEffect(() => {
    if (!waiting) return;
    const t = setInterval(refresh, 1500);
    return () => clearInterval(t);
  }, [waiting, refresh]);
  return (
    <section className="panel grid content-start gap-3 p-4 lg:col-span-2" aria-labelledby={id}>
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 id={id} className="text-base font-semibold">Cho phép gỡ phần mềm</h2>
          <p id={id + "d"} className="text-dim">Tắt thì gỡ trong Windows sẽ báo lỗi. Bật thì gỡ được như phần mềm thường, và tự tắt sau 24 giờ.</p>
        </div>
        <input type="checkbox" role="switch" className="switch mt-1" aria-labelledby={id} aria-describedby={id + "d"} checked={on} onChange={(e) => (e.target.checked ? setDialog("allow") : forbid.busy || forbid.submit())} />
      </div>
      <State d={d} on={on} allowed={allowed} online={online} known={known} />
      <ErrorNote error={forbid.error} />
      {!online && !d.removed && <Button className="justify-self-start" onClick={() => setDialog("offline")}>Gỡ khi máy không nối được</Button>}
      {dialog === "allow" && <AllowDialog d={d} onClose={() => setDialog(undefined)} />}
      {dialog === "offline" && <OfflineDialog d={d} onClose={() => setDialog(undefined)} />}
    </section>
  );
}

/** Chỉ nói gỡ được hay đã chặn khi chính máy đó báo về. */
function State({ d, on, allowed, online, known }: { d: Device; on: boolean; allowed: boolean; online: boolean; known: boolean }) {
  if (!known) return null;
  if (d.removed) return <Notice tone="warning">Phần mềm đã được gỡ khoảng {dateTime(d.last_seen_at!)}. Máy này không còn được giám sát. Không dùng nữa thì vào Máy và nhân viên để cho máy nghỉ.</Notice>;
  if (on) {
    const until = dateTime(d.removable_until!);
    if (!online) return <Notice tone="warning">Máy đang tắt hoặc mất mạng nên chưa nhận được. Máy sẽ nhận khi nối lại, trước {until}.</Notice>;
    if (!allowed) return <Notice tone="accent">Đang chờ máy nhận…</Notice>;
    return <Notice tone="warning">{d.lock_state === "UNLOCKED" ? <>Gỡ được ngay, tới {until}. Trên máy đó, mở Cài đặt của Windows, mục Ứng dụng, chọn DLP Agent rồi bấm Gỡ cài đặt.</> : "Máy đã nhận, nhưng đang bị khóa. Mở khóa máy trước rồi mới gỡ được."}</Notice>;
  }
  if (!allowed) return <Notice tone="good">Đang chặn gỡ.</Notice>;
  return online ? <Notice tone="accent">Đang chờ máy chặn lại…</Notice> : <Notice tone="warning">Máy mất mạng nên chưa biết bạn đã tắt. Quyền gỡ trên máy tự hết trong vòng 1 giờ.</Notice>;
}

function AllowDialog({ d, onClose }: { d: Device; onClose: () => void }) {
  const f = useSubmit(async () => {
    await withStepUp(() => must(api.POST("/devices/{id}/uninstall-permission", { params: { path: { id: d.id } } })));
    await reloadMachines();
  }, onClose);
  return (
    <Dialog title={`Cho phép gỡ phần mềm trên ${nameOf(d)}?`} onClose={onClose}>
      <form className="grid gap-4" onSubmit={f.submit}>
        <p>Trong 24 giờ tới, ai có quyền quản trị trên máy này đều gỡ được phần mềm. Gỡ xong, máy không còn được giám sát.</p>
        <ErrorNote error={f.error} />
        <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy}>Cho phép gỡ</Button></Actions>
      </form>
    </Dialog>
  );
}

function OfflineDialog({ d, onClose }: { d: Device; onClose: () => void }) {
  const [reason, setReason] = useState("");
  const [given, setGiven] = useState<{ token: string; expires_at: string }>();
  const f = useSubmit(async () => setGiven(await withStepUp(() => must(api.POST("/devices/{id}/uninstall-tokens", { params: { path: { id: d.id } }, body: { reason: reason.trim() } })))));
  return (
    <Dialog title={`Lệnh gỡ cho ${nameOf(d)}`} onClose={onClose}>
      {given ? (
        <>
          <p>Chạy lệnh này bằng quyền quản trị trên {nameOf(d)}, trước {dateTime(given.expires_at)}. Lệnh chỉ hiện một lần và chỉ dùng được cho máy này.</p>
          <Copy label="Lệnh gỡ" text={`msiexec /x dlp-agent.msi UNINSTALL_TOKEN=${given.token}`} />
          <Actions><Button onClick={onClose} kind="primary">Xong</Button></Actions>
        </>
      ) : (
        <form className="grid gap-4" onSubmit={f.submit}>
          <p>Dùng khi máy hỏng mạng nên không nhận được nút bật ở trang này. Máy đang bị khóa thì phải mở khóa trước.</p>
          <Reason value={reason} onChange={setReason} />
          <ErrorNote error={f.error} />
          <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={f.busy || !reasonOk(reason)}>Lấy lệnh gỡ</Button></Actions>
        </form>
      )}
    </Dialog>
  );
}
