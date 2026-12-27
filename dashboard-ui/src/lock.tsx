import { useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";

import { api, ApiError, type Device, type Incident, type LockCommand, must, queryClient, type Role, withStepUp } from "./lib/api";
import { useDevice } from "./lib/fleet";
import { can, fullName, isOnline, lockActions, nameOf, stepName } from "./lib/labels";
import { useTopic } from "./lib/live";
import { dateTime, time, useNow } from "./lib/time";
import { Actions, Button, Dialog, ErrorNote, Icon, Notice, Reason, reasonOk, toneText } from "./ui";

const settled = ["APPLIED", "PARTIAL", "FAILED", "EXPIRED", "CANCELLED", "SUPERSEDED"];
const SLOW = 10_000;

export const post = (device: string, body: { action: LockCommand["action"]; reason: string; incident_id?: string }, key: string) =>
  withStepUp(() => must(api.POST("/devices/{id}/lock-commands", { params: { path: { id: device }, header: { "Idempotency-Key": key } }, body })));

const failures: Record<string, string> = { EXPIRED: "Lệnh hết hạn trước khi máy kết nối lại.", CANCELLED: "Đã hủy lệnh.", SUPERSEDED: "Đã bị thay bằng lệnh mới hơn hoặc bằng mã khôi phục." };

/** Tiến trình theo trạng thái thật trong lock_commands. Chỉ nói "Đã khóa" khi máy đã ACK APPLIED. */
export function LockProgress({ id, device, retry }: { id: string; device: string; retry?: () => void }) {
  const now = useNow();
  const d = useDevice(device);
  const [error, setError] = useState<unknown>();
  const q = useQuery({
    queryKey: ["lock", id],
    queryFn: () => must(api.GET("/lock-commands/{id}", { params: { path: { id } } })),
    refetchInterval: (s) => (s.state.data && settled.includes(s.state.data.state) ? false : 2000),
  });
  useTopic("lock:" + id, (m) => {
    if (m.type === "changed") queryClient.invalidateQueries({ queryKey: ["lock", id] });
  });
  const c = q.data;
  if (!c) return q.error ? <ErrorNote error={q.error} retry={() => q.refetch()} /> : <p className="text-dim">Đang đọc trạng thái lệnh…</p>;
  const unlock = c.action === "UNLOCK";
  const online = d ? isOnline(d, now) : false;
  const cancel = async () => {
    setError(undefined);
    try {
      await withStepUp(() => must(api.POST("/lock-commands/{id}/cancel", { params: { path: { id } } })));
    } catch (e) {
      setError(e);
    }
    q.refetch();
  };
  const again = retry && <Button onClick={retry}>Thử lại</Button>;
  const slow = c.state === "DELIVERED" && !!c.delivered_at && now - Date.parse(c.delivered_at) > SLOW;
  const view = {
    PENDING: online
      ? <Notice tone="accent" action={<Button onClick={cancel}>Hủy lệnh</Button>}>Đang gửi lệnh…</Notice>
      : <Notice tone="warning" action={<Button onClick={cancel}>Hủy lệnh</Button>}>Máy đang offline. Lệnh sẽ chạy ngay khi máy kết nối lại, hết hạn {dateTime(c.expires_at)}.</Notice>,
    DELIVERED: slow
      ? <Notice tone="warning">Máy đã nhận lệnh lúc {time(c.delivered_at!)} nhưng quá 10 giây chưa xác nhận. Chưa thể coi là đã {unlock ? "mở khóa" : "khóa"}.</Notice>
      : <Notice tone="accent">Máy đã nhận, đang {unlock ? "mở khóa" : "khóa"}…</Notice>,
    APPLIED: <Notice tone="good">{unlock ? "Đã mở khóa" : "Đã khóa"} lúc {c.acked_at && time(c.acked_at)} ({c.acked_at && ((Date.parse(c.acked_at) - Date.parse(c.created_at)) / 1000).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} giây)</Notice>,
    PARTIAL: <Notice tone="serious" action={again}>{partial(c)}</Notice>,
    FAILED: <Notice tone="critical" action={again}>Không {unlock ? "mở khóa" : "khóa"} được. {c.ack?.error || c.ack?.steps?.find((s) => s.status === "error")?.detail || "Máy không cho biết lý do."}</Notice>,
    EXPIRED: <Notice tone="critical" action={again}>{failures.EXPIRED}</Notice>,
    CANCELLED: <Notice tone="dim">{failures.CANCELLED}</Notice>,
    SUPERSEDED: <Notice tone="dim">{failures.SUPERSEDED}</Notice>,
  }[c.state];
  return (
    <div className="grid gap-2" data-state={c.state}>
      {view}
      {!!c.ack?.steps?.length && (
        <ul className="grid gap-1 pl-3">
          {c.ack.steps.filter((s) => s.status !== "skipped").map((s, i) => (
            <li key={i} className="flex gap-2"><Icon name={s.status === "ok" ? "check" : "x"} className={`mt-0.5 ${toneText[s.status === "ok" ? "good" : "critical"]}`} /><span>{stepName(s.name)}{s.detail ? `: ${s.detail}` : ""}</span></li>
          ))}
        </ul>
      )}
      <ErrorNote error={error} />
    </div>
  );
}

function partial(c: LockCommand) {
  const names = (ok: boolean) => (c.ack?.steps ?? []).filter((s) => s.status !== "skipped" && (s.status === "ok") === ok).map((s) => stepName(s.name).toLowerCase());
  return `Mới ${c.action === "UNLOCK" ? "mở khóa" : "khóa"} được một phần. Đã xong: ${names(true).join(", ") || "chưa có bước nào"}. Chưa được: ${names(false).join(", ") || "không rõ"}.`;
}

function useSend(devices: Device[]) {
  // Mỗi lần mở hộp thoại là một khóa cho mỗi máy: bấm lại khi mạng chập chờn không tạo lệnh thứ hai.
  const keys = useRef(new Map(devices.map((d) => [d.id, crypto.randomUUID()])));
  const [sent, setSent] = useState<Record<string, string>>({});
  const [errors, setErrors] = useState<Record<string, unknown>>({});
  const [busy, setBusy] = useState(false);
  const send = async (only: Device[], body: Parameters<typeof post>[1]) => {
    setBusy(true);
    setErrors({});
    for (const d of only) {
      try {
        const c = await post(d.id, body, keys.current.get(d.id)!);
        setSent((s) => ({ ...s, [d.id]: c.id }));
      } catch (e) {
        setErrors((s) => ({ ...s, [d.id]: e }));
        // Hủy xác thực hoặc cần duyệt thì các máy sau cũng sẽ vướng y như vậy.
        if (e instanceof ApiError && (e.status === 0 || e.code === "approval_required")) break;
      }
    }
    setBusy(false);
    queryClient.invalidateQueries({ queryKey: ["locks"] });
  };
  const retry = (d: Device) => {
    keys.current.set(d.id, crypto.randomUUID());
    setSent(({ [d.id]: _, ...rest }) => rest);
  };
  return { send, sent, errors, busy, retry };
}

const subject = (devices: Device[]) => (devices.length === 1 ? `${fullName(devices[0]!)}${devices[0]!.owner_name && devices[0]!.owner_name !== devices[0]!.label ? ` của ${devices[0]!.owner_name}` : ""}` : `${devices.length} máy`);

function Results({ devices, state, onRetry }: { devices: Device[]; state: ReturnType<typeof useSend>; onRetry: (d: Device) => void }) {
  return devices.filter((d) => state.sent[d.id] || state.errors[d.id]).map((d) => (
    <section key={d.id} className="grid gap-1">
      {devices.length > 1 && <h3 className="font-semibold">{fullName(d)}</h3>}
      {state.sent[d.id] ? <LockProgress id={state.sent[d.id]!} device={d.id} retry={() => onRetry(d)} /> : <ErrorNote error={state.errors[d.id]} />}
    </section>
  ));
}

export function LockDialog({ devices, incidentId, onClose }: { devices: Device[]; incidentId?: string; onClose: () => void }) {
  const [action, setAction] = useState<"SOFT_LOCK" | "HARD_ISOLATE">("HARD_ISOLATE");
  const [reason, setReason] = useState("");
  const [incident, setIncident] = useState<string>();
  const one = devices.length === 1 ? devices[0]! : undefined;
  const incidents = useQuery({
    queryKey: ["incidents", "open", one?.id],
    queryFn: () => must(api.GET("/incidents", { params: { query: { status: "open", device_id: one!.id } } })),
    enabled: !!one,
  });
  const chosen = incident ?? incidentId ?? incidents.data?.items[0]?.id ?? "";
  const state = useSend(devices);
  const waiting = devices.filter((d) => !state.sent[d.id]);
  const submit = (e: { preventDefault: () => void }) => {
    e.preventDefault();
    if (reasonOk(reason)) state.send(waiting, { action, reason: reason.trim(), ...(chosen && one ? { incident_id: chosen } : {}) });
  };
  return (
    <Dialog title={`Khóa máy ${subject(devices)}?`} onClose={onClose}>
      <Results devices={devices} state={state} onRetry={state.retry} />
      <form onSubmit={submit} className="grid gap-4">
        {waiting.length > 0 && (
          <>
            <fieldset className="grid gap-2">
              <legend className="label">Mức khóa</legend>
              {([["SOFT_LOCK", "Khóa mềm", "Khóa màn hình, chặn internet, vẫn vào được mạng nội bộ."], ["HARD_ISOLATE", "Cô lập", "Khóa màn hình, ngắt phiên, chỉ còn kết nối tới máy chủ DLP."]] as const).map(([v, name, text]) => (
                <label key={v} className="flex gap-2"><input type="radio" name="action" value={v} checked={action === v} onChange={() => setAction(v)} /><span><strong>{name}.</strong> {text}</span></label>
              ))}
            </fieldset>
            <Reason value={reason} onChange={setReason} />
            {one && (
              <label className="block">
                <span className="label">Sự cố liên quan</span>
                <select className="field w-full" value={chosen} onChange={(e) => setIncident(e.target.value)}>
                  <option value="">Không gắn sự cố</option>
                  {incidents.data?.items.map((i: Incident) => <option key={i.id} value={i.id}>{i.summary}, điểm {i.max_score}</option>)}
                </select>
              </label>
            )}
            <p className="text-dim">Công việc chưa lưu vẫn mở trên máy, không bị đóng.</p>
          </>
        )}
        <Actions>
          <Button onClick={onClose} autoFocus>{waiting.length ? "Hủy" : "Đóng"}</Button>
          {waiting.length > 0 && <Button type="submit" kind="danger" disabled={state.busy || !reasonOk(reason)}>{state.busy ? "Đang gửi…" : `Khóa ${one ? "máy " + nameOf(one) : waiting.length + " máy"}`}</Button>}
        </Actions>
      </form>
    </Dialog>
  );
}

export function UnlockDialog({ device, onClose }: { device: Device; onClose: () => void }) {
  const [finding, setFinding] = useState("");
  const [reason, setReason] = useState("");
  const state = useSend([device]);
  const ready = reasonOk(finding) && reasonOk(reason);
  return (
    <Dialog title={`Mở khóa máy ${subject([device])}?`} onClose={onClose}>
      <Results devices={[device]} state={state} onRetry={state.retry} />
      <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); if (ready) state.send([device], { action: "UNLOCK", reason: `${reason.trim()}\nKết luận: ${finding.trim()}`.slice(0, 1000) }); }}>
        {!state.sent[device.id] && (
          <>
            <Reason label="Kết luận điều tra" hint="Đã xác minh được gì, tối thiểu 10 ký tự." value={finding} onChange={setFinding} />
            <Reason value={reason} onChange={setReason} />
          </>
        )}
        <Actions>
          <Button onClick={onClose} autoFocus>{state.sent[device.id] ? "Đóng" : "Hủy"}</Button>
          {!state.sent[device.id] && <Button type="submit" kind="primary" disabled={!ready || state.busy}>{state.busy ? "Đang gửi…" : "Mở khóa"}</Button>}
        </Actions>
      </form>
    </Dialog>
  );
}

export function RecoveryDialog({ device, onClose }: { device: Device; onClose: () => void }) {
  const [challenge, setChallenge] = useState("");
  const [reason, setReason] = useState("");
  const [checked, setChecked] = useState(false);
  const [code, setCode] = useState<string>();
  const [error, setError] = useState<unknown>();
  const submit = async (e: { preventDefault: () => void }) => {
    e.preventDefault();
    setError(undefined);
    try {
      setCode((await withStepUp(() => must(api.POST("/devices/{id}/recovery-codes", { params: { path: { id: device.id } }, body: { challenge, reason: reason.trim() } })))).code);
    } catch (x) {
      setError(x);
    }
  };
  return (
    <Dialog title={`Mã mở khóa offline cho ${fullName(device)}`} onClose={onClose}>
      {code ? (
        <>
          <p>Đọc mã này cho nhân viên. Mã chỉ hiện một lần và chỉ dùng được với mã thử thách vừa nhập.</p>
          <output className="rounded border border-line bg-raised p-4 text-center font-mono text-2xl tracking-widest">{code}</output>
          <Actions><Button onClick={onClose} kind="primary">Đã đọc xong</Button></Actions>
        </>
      ) : (
        <form className="grid gap-4" onSubmit={submit}>
          <label className="block">
            <span className="label">Mã thử thách trên màn hình khóa</span>
            <input className="field w-48 font-mono uppercase tracking-widest" value={challenge} onChange={(e) => setChallenge(e.target.value)} autoComplete="off" required maxLength={12} autoFocus />
          </label>
          <label className="flex gap-2"><input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />Đã gọi lại số nội bộ để xác minh đúng người.</label>
          <Reason value={reason} onChange={setReason} />
          <ErrorNote error={error} />
          <Actions><Button onClick={onClose}>Hủy</Button><Button type="submit" kind="primary" disabled={!checked || !challenge || !reasonOk(reason)}>Cấp mã</Button></Actions>
        </form>
      )}
    </Dialog>
  );
}

export function ApproveBulkDialog({ self, onClose }: { self: string; onClose: () => void }) {
  const [who, setWho] = useState("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState<string>();
  const [error, setError] = useState<unknown>();
  const admins = useQuery({ queryKey: ["admins"], queryFn: () => must(api.GET("/admins")) });
  const submit = async (e: { preventDefault: () => void }) => {
    e.preventDefault();
    setError(undefined);
    try {
      setUntil((await withStepUp(() => must(api.POST("/lock-approvals", { body: { requested_for: who, reason: reason.trim() } })))).expires_at);
    } catch (x) {
      setError(x);
    }
  };
  return (
    <Dialog title="Duyệt khóa từ 5 máy trở lên" onClose={onClose}>
      <form className="grid gap-4" onSubmit={submit}>
        <p>Một người chỉ khóa được 4 máy trong một giờ. Duyệt ở đây để đồng nghiệp khóa nhiều hơn. Không tự duyệt cho mình được.</p>
        {until ? <Notice tone="good">Đã duyệt, có hiệu lực tới {time(until)}.</Notice> : (
          <>
            <label className="block">
              <span className="label">Người được duyệt</span>
              <select className="field w-full" value={who} onChange={(e) => setWho(e.target.value)} required>
                <option value="">Chọn người ứng phó</option>
                {admins.data?.items.filter((a) => can.lock({ role: a.role as Role }) && a.id !== self).map((a) => <option key={a.id} value={a.id}>{a.display_name}</option>)}
              </select>
            </label>
            <Reason value={reason} onChange={setReason} />
          </>
        )}
        <ErrorNote error={error ?? admins.error} />
        <Actions><Button onClick={onClose}>{until ? "Đóng" : "Hủy"}</Button>{!until && <Button type="submit" kind="primary" disabled={!who || !reasonOk(reason)}>Duyệt</Button>}</Actions>
      </form>
    </Dialog>
  );
}

export function LockHistory({ device, canLock }: { device: Device; canLock: boolean }) {
  const q = useQuery({ queryKey: ["locks", device.id], queryFn: () => must(api.GET("/devices/{id}/lock-commands", { params: { path: { id: device.id } } })) });
  const [recovery, setRecovery] = useState(false);
  return (
    <div className="grid content-start gap-3">
      {canLock && <div><Button onClick={() => setRecovery(true)}>Cấp mã mở khóa offline</Button></div>}
      <ErrorNote error={q.error} retry={() => q.refetch()} />
      {q.data?.items.length === 0 && <p className="text-dim">Máy này chưa từng bị khóa.</p>}
      {q.data?.items.map((c) => (
        <article key={c.id} className="panel grid gap-2 p-3">
          <h3 className="font-semibold">{lockActions[c.action]} <span className="font-normal text-dim">lúc {dateTime(c.created_at)}, {c.origin === "agent_local" ? "máy tự khóa theo luật" : `do ${c.requested_by_name ?? "hệ thống"}`}</span></h3>
          <p className="whitespace-pre-line">{c.reason}</p>
          <LockProgress id={c.id} device={device.id} />
        </article>
      ))}
      {recovery && <RecoveryDialog device={device} onClose={() => setRecovery(false)} />}
    </div>
  );
}
