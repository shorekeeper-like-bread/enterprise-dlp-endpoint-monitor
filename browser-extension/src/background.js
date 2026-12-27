// Service worker: ghi lượt truy cập, đo thời gian xem, chuyển mọi thứ cho agent qua native messaging.
// Trạng thái nằm trong storage.session vì trình duyệt có thể tắt service worker bất cứ lúc nào.
const HOST = 'vn.congty.dlp';
const MAX_QUEUE = 5000;
const IDLE_AFTER_S = 120;
// Agent chỉ giữ 512 ký tự đầu của đường dẫn. Để nguyên thì một trang có địa chỉ dài hàng MB làm tắc cả hàng đợi.
const MAX_URL = 2048;
const MAX_TITLE = 300;

const browser = navigator.userAgentData?.brands.some((b) => b.brand === 'Microsoft Edge') ? 'edge' : 'chrome';
const session = chrome.storage.session;

// Các sự kiện đến dồn dập đều đọc rồi ghi storage; xếp hàng để không ghi đè nhau.
let chain = Promise.resolve();
const serial = (work) => {
  chain = chain.then(work).catch((e) => console.warn('dlp', e));
  return chain;
};

// Bỏ query, fragment và thông tin đăng nhập ngay tại đây, trước khi dữ liệu rời trình duyệt.
function clean(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? (u.origin + u.pathname).slice(0, MAX_URL) : null;
  } catch {
    return null;
  }
}

let port = null;
let waiting = false; // đang chờ agent trả lời tin đầu hàng

function connect() {
  if (port) return;
  const p = chrome.runtime.connectNative(HOST);
  port = p;
  waiting = false;
  p.onMessage.addListener((reply) => serial(async () => {
    waiting = false;
    if (!reply.ok) return; // agent đang khởi động lại, alarm sẽ thử tiếp
    const { queue = [] } = await session.get('queue');
    queue.shift();
    await session.set({ queue });
    pump(queue);
  }));
  p.onDisconnect.addListener(() => {
    void chrome.runtime.lastError; // đọc để trình duyệt không ghi lỗi
    if (port !== p) return;
    port = null;
    waiting = false; // tin đầu hàng chưa được nhận, lần nối sau gửi lại
  });
}

function pump(queue) {
  if (!queue.length || waiting) return;
  connect();
  port.postMessage(queue[0]); // ném lỗi nếu cổng vừa đứt; khi đó chưa tính là đang chờ
  waiting = true;
}

async function send(message) {
  const { queue = [] } = await session.get('queue');
  queue.push({ browser, ...message });
  if (queue.length > MAX_QUEUE) queue.splice(1, queue.length - MAX_QUEUE); // tin đầu có thể đang gửi
  await session.set({ queue });
  pump(queue);
}

// 'committed': tải trang thật, luôn tính một lượt. Còn lại chỉ tính khi đổi sang trang khác.
// Chrome báo tabs.onUpdated trước onCommitted cho cùng một lần tải; `early` để không tính hai lần, dùng một lần rồi bỏ.
// `at` là lúc sự kiện đến: máy chậm thì lúc xử lý trễ hơn nhiều giây.
async function visited(tabId, rawUrl, from, at = Date.now()) {
  const url = clean(rawUrl);
  const key = `tab${tabId}`;
  const { [key]: last } = await session.get(key);
  const same = last?.url === url;
  if (from === 'updated' && same) return;
  await session.set({ [key]: { url, early: from === 'updated' ? at : 0 } });
  if (same && (from === 'history' || at - last.early < 10_000)) return;
  if (url) await send({ type: 'visit', url });
  const { view } = await session.get('view');
  if (view?.tabId === tabId) await look();
}

// Chốt thời gian xem của trang đang mở, rồi bắt đầu tính cho trang hiện tại.
async function look() {
  const now = Date.now();
  const { view } = await session.get('view');
  if (view?.url) {
    const active_s = Math.round((now - view.since) / 1000);
    // Máy ngủ hoặc service worker ngưng lâu: khoảng trống đó không phải thời gian xem.
    if (active_s > 0) await send({ type: 'visit', url: view.url, title: (view.title ?? '').slice(0, MAX_TITLE).toWellFormed(), active_s: Math.min(active_s, 120) });
  }
  let next = null;
  const focused = await chrome.windows.getLastFocused({ populate: true }).catch(() => null);
  const tab = focused?.focused ? focused.tabs?.find((t) => t.active) : null;
  if (tab && (await chrome.idle.queryState(IDLE_AFTER_S)) === 'active') {
    next = { tabId: tab.id, url: clean(tab.url), title: tab.title, since: now };
  }
  await session.set({ view: next });
}

chrome.webNavigation.onCommitted.addListener((d) => {
  // Trang tải trước chưa ai xem; khi được mở thật thì tabs.onUpdated báo.
  if (d.frameId === 0 && d.documentLifecycle !== 'prerender') {
    const at = Date.now();
    serial(() => visited(d.tabId, d.url, 'committed', at));
  }
});
chrome.webNavigation.onHistoryStateUpdated.addListener((d) => {
  if (d.frameId === 0) serial(() => visited(d.tabId, d.url, 'history'));
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
  const at = Date.now();
  if (change.url) serial(() => visited(tabId, change.url, 'updated', at));
  if (change.title) {
    serial(async () => {
      const { view } = await session.get('view');
      if (view?.tabId === tabId) await session.set({ view: { ...view, title: change.title } });
    });
  }
});
chrome.tabs.onActivated.addListener(() => serial(look));
chrome.windows.onFocusChanged.addListener(() => serial(look));
chrome.tabs.onRemoved.addListener((tabId) => serial(async () => {
  await session.remove(`tab${tabId}`);
  await look();
}));
chrome.idle.setDetectionInterval(IDLE_AFTER_S);
chrome.idle.onStateChanged.addListener(() => serial(look));

chrome.runtime.onMessage.addListener((message, sender) => {
  // Khung con (hộp chọn file của Google, v.v.) được tính cho trang người dùng đang thấy.
  const url = clean(sender.tab?.url ?? sender.url);
  if (!url) return;
  if (message.type === 'upload') serial(() => send({ type: 'upload', url, how: message.how, files: message.files }));
  if (message.type === 'pasted') serial(() => send({ type: 'pasted', url, class: message.class, lines: message.lines }));
});

const hello = () => serial(async () => {
  await send({ type: 'hello', version: chrome.runtime.getManifest().version });
  await look();
});
chrome.alarms.onAlarm.addListener(hello);
chrome.runtime.onStartup.addListener(hello);
chrome.runtime.onInstalled.addListener(hello);
serial(async () => {
  if (!(await chrome.alarms.get('tick'))) await chrome.alarms.create('tick', { periodInMinutes: 1 });
});
