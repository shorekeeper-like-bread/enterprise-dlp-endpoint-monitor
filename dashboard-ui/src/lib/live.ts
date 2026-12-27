import { useEffect, useRef, useSyncExternalStore } from "react";

import { queryClient } from "./api";
import { serverNow } from "./time";

export interface LiveMessage {
  topic: string;
  type: "subscribed" | "error" | "devices" | "telemetry" | "events" | "changed";
  data?: unknown;
}
type Listener = (m: LiveMessage) => void;

const PING = 15_000;
const topics = new Map<string, Set<Listener>>();
const watchers = new Set<() => void>();
let socket: WebSocket | undefined;
let attempts = 0;
let started = false;
let answered = 0;
let state = { connected: false, stoppedAt: 0 };

function setState(next: typeof state) {
  state = next;
  watchers.forEach((w) => w());
}

function send(type: "subscribe" | "unsubscribe", topic: string) {
  if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type, topic }));
}

function connect() {
  const ws = new WebSocket(`wss://${location.host}/ws/v1`);
  socket = ws;
  ws.onopen = () => {
    answered = Date.now();
    for (const t of topics.keys()) send("subscribe", t);
    // Có thể đã lỡ thay đổi trong lúc mất kết nối nên đọc lại mọi thứ đang mở.
    if (attempts > 0 || state.stoppedAt) queryClient.invalidateQueries();
    attempts = 0;
    setState({ connected: true, stoppedAt: 0 });
  };
  ws.onmessage = (e) => {
    answered = Date.now();
    const m = JSON.parse(e.data) as LiveMessage;
    topics.get(m.topic)?.forEach((l) => l(m));
  };
  ws.onclose = () => {
    if (socket !== ws) return;
    if (!state.stoppedAt) setState({ connected: false, stoppedAt: serverNow() });
    // Phiên có thể đã hết hạn: gọi /me để API tự chuyển sang trang đăng nhập.
    if (++attempts > 1) queryClient.invalidateQueries({ queryKey: ["me"] });
    setTimeout(connect, Math.min(1000 * 2 ** Math.min(attempts, 4), 15_000) * (0.7 + Math.random() * 0.6));
  };
}

function start() {
  if (started) return;
  started = true;
  connect();
  // Rút dây mạng thì trình duyệt không báo gì, nên tự hỏi định kỳ và ngắt khi không có trả lời.
  setInterval(() => {
    if (socket?.readyState !== WebSocket.OPEN) return;
    if (Date.now() - answered > PING * 2) {
      const dead = socket;
      dead.close();
      dead.onclose?.(new CloseEvent("close"));
      dead.onclose = null;
    } else send("subscribe", "fleet");
  }, PING);
}

/** Nhận tin của một topic chừng nào component còn hiển thị. */
export function useTopic(topic: string | undefined, listener: Listener) {
  const latest = useRef(listener);
  latest.current = listener;
  useEffect(() => {
    if (!topic) return;
    start();
    const l: Listener = (m) => latest.current(m);
    const set = topics.get(topic) ?? new Set();
    set.add(l);
    topics.set(topic, set);
    if (set.size === 1) send("subscribe", topic);
    return () => {
      set.delete(l);
      if (set.size === 0) {
        topics.delete(topic);
        send("unsubscribe", topic);
      }
    };
  }, [topic]);
}

export const useLiveState = () =>
  useSyncExternalStore(
    (w) => (watchers.add(w), () => watchers.delete(w)),
    () => state,
  );
