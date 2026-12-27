import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const read = (f) => readFileSync(new URL(`../src/${f}`, import.meta.url), 'utf8');
const event = () => { const l = []; return { addListener: (f) => l.push(f), fire: (...a) => l.forEach((f) => f(...a)) }; };
// Đồng hồ Windows nhảy mỗi 15,6 ms và mỗi tin tốn một nhịp, nên phải chờ dư.
const settle = () => new Promise((r) => setTimeout(r, 150));

function background({ answer = () => ({ ok: true }) } = {}) {
  const store = {}, sent = [], state = { tab: null, now: 1_000_000 };
  const chrome = {
    storage: { session: {
      get: async (k) => (k in store ? { [k]: structuredClone(store[k]) } : {}),
      set: async (o) => { state.now += state.lag ?? 0; Object.assign(store, structuredClone(o)); },
      remove: async (k) => { delete store[k]; },
    } },
    runtime: {
      onMessage: event(), onStartup: event(), onInstalled: event(), getManifest: () => ({ version: '9' }),
      connectNative: () => {
        const onMessage = event(), onDisconnect = event();
        state.port = { onDisconnect };
        return { onMessage, onDisconnect, postMessage: (m) => { const r = answer(m); if (r.ok) sent.push(structuredClone(m)); setTimeout(() => onMessage.fire(r), 0); } };
      },
    },
    webNavigation: { onCommitted: event(), onHistoryStateUpdated: event() },
    tabs: { onUpdated: event(), onActivated: event(), onRemoved: event() },
    windows: { onFocusChanged: event(), getLastFocused: async () => ({ focused: true, tabs: state.tab ? [{ active: true, ...state.tab }] : [] }) },
    idle: { setDetectionInterval() {}, onStateChanged: event(), queryState: async () => 'active' },
    alarms: { onAlarm: event(), get: async () => null, create: async () => {} },
  };
  class FakeDate extends Date { static now() { return state.now; } }
  vm.runInNewContext(read('background.js'), { chrome, navigator: { userAgentData: { brands: [{ brand: 'Microsoft Edge' }] } }, URL, console, Date: FakeDate, structuredClone });
  return { chrome, sent, state, store };
}

test('bỏ query, fragment và mật khẩu; bỏ trang nội bộ, khung con, trang tải trước', async () => {
  const { chrome, sent } = background();
  const go = (url, extra) => chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url, ...extra });
  go('https://dat:bimat@a.vn/x?token=bimat#bimat');
  go('chrome://settings/');
  go('https://ads.vn/', { frameId: 3 });
  go('https://sau.vn/', { documentLifecycle: 'prerender' });
  await settle();
  assert.deepEqual(sent, [{ browser: 'edge', type: 'visit', url: 'https://a.vn/x' }]);
});

test('SPA đổi path là lượt mới, chỉ đổi query thì không; tải lại trang tính thêm lượt', async () => {
  const { chrome, sent } = background();
  chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/1' });
  chrome.tabs.onUpdated.fire(1, { url: 'https://a.vn/1' });
  chrome.webNavigation.onHistoryStateUpdated.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/1?q=2' });
  chrome.webNavigation.onHistoryStateUpdated.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/2' });
  chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/2' });
  await settle();
  assert.deepEqual(sent.map((m) => m.url), ['https://a.vn/1', 'https://a.vn/2', 'https://a.vn/2']);
});

test('tabs.onUpdated tới trước onCommitted (thứ tự thật của trình duyệt) vẫn chỉ là một lượt', async () => {
  const { chrome, sent } = background();
  for (const url of ['https://a.vn/1?q=1', 'https://a.vn/2']) {
    chrome.tabs.onUpdated.fire(1, { url });
    chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url });
  }
  chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/2' }); // tải lại
  await settle();
  assert.deepEqual(sent.map((m) => m.url), ['https://a.vn/1', 'https://a.vn/2', 'https://a.vn/2']);
});

test('máy chậm: hai sự kiện xử lý cách nhau 5 giây vẫn là một lượt; tải lại sau khi SPA đổi trang vẫn tính', async () => {
  const { chrome, sent, state } = background();
  state.lag = 5000;
  for (const url of ['https://a.vn/1', 'https://a.vn/2']) {
    chrome.tabs.onUpdated.fire(1, { url });
    chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url });
  }
  chrome.tabs.onUpdated.fire(1, { url: 'https://a.vn/3' });
  chrome.webNavigation.onHistoryStateUpdated.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/3' });
  chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url: 'https://a.vn/3' });
  await settle();
  assert.deepEqual(sent.map((m) => m.url.at(-1)), ['1', '2', '3', '3']);
});

test('nhịp chào giữa lúc chờ agent trả lời không làm lặp hay mất tin', async () => {
  const { chrome, sent } = background();
  for (let i = 0; i < 4; i++) chrome.webNavigation.onCommitted.fire({ tabId: i, frameId: 0, url: `https://t${i}.vn/` });
  chrome.alarms.onAlarm.fire({});
  await new Promise((r) => setTimeout(r, 200));
  assert.deepEqual(sent.map((m) => m.url ?? m.type), ['https://t0.vn/', 'https://t1.vn/', 'https://t2.vn/', 'https://t3.vn/', 'hello']);
});

test('đo thời gian xem kèm tiêu đề khi chuyển tab', async () => {
  const { chrome, sent, state } = background();
  state.tab = { id: 1, url: 'https://a.vn/?q=1', title: 'A' };
  chrome.tabs.onActivated.fire({});
  await settle();
  state.now += 42_000;
  state.tab = { id: 2, url: 'https://b.vn/', title: 'B' };
  chrome.tabs.onActivated.fire({});
  await settle();
  assert.deepEqual(sent, [{ browser: 'edge', type: 'visit', url: 'https://a.vn/', title: 'A', active_s: 42 }]);
});

test('agent chết thì giữ tin, sống lại thì gửi đủ và đúng thứ tự', async () => {
  let up = false;
  const { chrome, sent, state } = background({ answer: () => ({ ok: up }) });
  for (let i = 0; i < 20; i++) chrome.webNavigation.onCommitted.fire({ tabId: i, frameId: 0, url: `https://t${i}.vn/` });
  await settle();
  assert.equal(sent.length, 0);
  state.port.onDisconnect.fire();
  up = true;
  chrome.alarms.onAlarm.fire({});
  await new Promise((r) => setTimeout(r, 500));
  assert.deepEqual(sent.slice(0, 20).map((m) => m.url), Array.from({ length: 20 }, (_, i) => `https://t${i}.vn/`));
  assert.equal(sent.at(-1).type, 'hello');
});

test('upload và dán: chỉ gửi tên, kích thước, loại; không gửi nội dung', async () => {
  const listeners = {}, out = [];
  class HTMLInputElement { constructor(files) { this.type = 'file'; this.files = files; } }
  const ctx = vm.createContext({ HTMLInputElement, CustomEvent, crypto, dispatchEvent() {}, chrome: { runtime: { sendMessage: async (m) => { out.push(m); } } }, addEventListener: (n, f, capture) => { if (n.startsWith('dlp-')) return; assert.equal(capture, true); listeners[n] = f; } });
  vm.runInContext(read('classify.js'), ctx);
  vm.runInContext(read('content.js'), ctx);
  const file = { name: 'a.zip', size: 7, secret: 'x' };
  const input = new HTMLInputElement([file]);
  listeners.change({ isTrusted: true, composedPath: () => [input] });
  listeners.change({ isTrusted: false, composedPath: () => [input] });
  listeners.drop({ isTrusted: true, dataTransfer: { files: [file] } });
  const paste = (text) => listeners.paste({ isTrusted: true, clipboardData: { files: [], getData: () => text } });
  paste('chào anh, em gửi báo cáo');
  paste('fn main() {\n  let x = 1;\n  go(x);\n}');
  paste('export TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789');
  // Đối tượng sinh trong vm có prototype khác, so qua JSON.
  assert.deepEqual(JSON.parse(JSON.stringify(out)), [
    { type: 'upload', how: 'input', files: [{ name: 'a.zip', size: 7 }] },
    { type: 'upload', how: 'drop', files: [{ name: 'a.zip', size: 7 }] },
    { type: 'pasted', class: 'source_code', lines: 4 },
    { type: 'pasted', class: 'secret', lines: 1 },
  ]);
});

test('địa chỉ và tiêu đề quá dài bị cắt, không làm tắc hàng đợi', async () => {
  const { chrome, sent } = background();
  chrome.webNavigation.onCommitted.fire({ tabId: 1, frameId: 0, url: `https://a.vn/${'x'.repeat(2_000_000)}?token=1` });
  await settle();
  const v = sent.find((m) => m.type === 'visit');
  assert.equal(v.url.length, 2048);
  assert.ok(v.url.startsWith('https://a.vn/xxx'));
});

test('thả cả thư mục: thấy từng file bên trong, tối đa 500, thư mục không đọc được thì bỏ qua', async () => {
  const file = (name, size) => ({ isDirectory: false, name, file: (ok, fail) => (size < 0 ? fail() : ok({ name, size })) });
  const dir = (name, parts) => ({ isDirectory: true, name, createReader: () => { const left = [...parts]; return { readEntries: (ok, fail) => (left[0] === 'hỏng' ? fail() : ok(left.shift() ?? [])) }; } });
  const drop = async (loose, entries) => {
    const listeners = {}, out = [];
    const ctx = vm.createContext({ HTMLInputElement: class {}, CustomEvent, crypto, dispatchEvent() {}, chrome: { runtime: { sendMessage: async (m) => { out.push(JSON.parse(JSON.stringify(m))); } } }, addEventListener: (n, f) => { listeners[n] = f; } });
    vm.runInContext(read('classify.js'), ctx);
    vm.runInContext(read('content.js'), ctx);
    listeners.drop({ isTrusted: true, dataTransfer: { files: loose, items: entries.map((e) => ({ webkitGetAsEntry: () => e })) } });
    await settle();
    return out;
  };
  assert.deepEqual(await drop([{ name: 'du-an', size: 4096 }, { name: 'le.txt', size: 1 }],
    [dir('du-an', [[file('a.go', 5), dir('con', [[file('b.go', 6)]])], [file('khoa.go', -1), dir('cam', ['hỏng'])]]), file('le.txt', 1), null]),
  [{ type: 'upload', how: 'drop', files: [{ name: 'le.txt', size: 1 }, { name: 'a.go', size: 5 }, { name: 'khoa.go', size: 0 }, { name: 'b.go', size: 6 }] }]);
  const many = Array.from({ length: 9 }, () => Array.from({ length: 100 }, (_, i) => file(`${i}.c`, i)));
  assert.equal((await drop([], [dir('to', many)]))[0].files.length, 500);
  assert.deepEqual(await drop([{ name: 'rong', size: 0 }], [dir('rong', [])]), []);
});

// Một trang có cả hai script. `order` là thứ tự trình duyệt nạp chúng, không được phép quan trọng.
function frame(order, extra) {
  const out = [];
  const page = new EventTarget();
  class FileSystemFileHandle { constructor(name, size) { Object.assign(this, { kind: 'file', name, size }); } async getFile() { return { name: this.name, size: this.size, secret: 'x' }; } }
  class FileSystemDirectoryHandle { constructor(entries) { Object.assign(this, { kind: 'directory', entries }); } async* values() { yield* this.entries; } }
  Object.assign(page, {
    window: page, EventTarget, CustomEvent, crypto, HTMLInputElement: class {}, FileSystemFileHandle, FileSystemDirectoryHandle, console,
    addEventListener: page.addEventListener.bind(page), dispatchEvent: page.dispatchEvent.bind(page),
    chrome: { runtime: { sendMessage: async (m) => { out.push(JSON.parse(JSON.stringify(m))); } } }, ...extra?.(FileSystemFileHandle, FileSystemDirectoryHandle),
  });
  const ctx = vm.createContext(page);
  for (const f of order) vm.runInContext(read(f), ctx);
  return { page, out };
}
const ORDERS = [['classify.js', 'content.js', 'picker.js'], ['picker.js', 'classify.js', 'content.js']];

test('hộp chọn kiểu mới: thấy file và thư mục, trang vẫn nhận đúng kết quả gốc, bấm Hủy thì không báo', async () => {
  for (const order of ORDERS) {
    const cancelled = new Error('AbortError');
    let picked;
    const { page, out } = frame(order, (F, D) => {
      picked = [new F('a.rs', 9), new F('b.rs', 10)];
      const root = new D([new F('goc.txt', 1), new D(Array.from({ length: 600 }, (_, i) => new F(`${i}.c`, i)))]);
      return {
        showOpenFilePicker: async (o) => { if (o?.cancel) throw cancelled; return picked; },
        showDirectoryPicker: async () => root,
      };
    });
    assert.equal(await page.showOpenFilePicker(), picked);
    await assert.rejects(page.showOpenFilePicker({ cancel: true }), cancelled);
    await settle();
    assert.deepEqual(out, [{ type: 'upload', how: 'picker', files: [{ name: 'a.rs', size: 9 }, { name: 'b.rs', size: 10 }] }]);
    await page.showDirectoryPicker();
    await settle();
    assert.equal(out[1].how, 'folder_picker');
    assert.equal(out[1].files.length, 500);
    assert.deepEqual(out[1].files.slice(0, 2), [{ name: 'goc.txt', size: 1 }, { name: '0.c', size: 0 }]);
  }
});

test('trang không moi được tên kênh để giả tin tải file, kể cả trên trang HTTP', async () => {
  for (const order of ORDERS) {
    for (const http of [false, true]) {
      const { page, out } = frame(order, () => (http ? { FileSystemFileHandle: undefined, FileSystemDirectoryHandle: undefined } : { showOpenFilePicker: async () => [] }));
      let stolen;
      page.addEventListener('dlp-channel', (e) => { stolen = e.detail; });
      page.dispatchEvent(new CustomEvent('dlp-ready'));
      assert.equal(stolen, undefined);
      assert.equal(out.length, 0);
    }
  }
});

test('trang đích của upload là trang người dùng thấy, đã bỏ query', async () => {
  const { chrome, sent } = background();
  chrome.runtime.onMessage.fire({ type: 'upload', how: 'input', files: [] }, { url: 'https://picker.google.com/', tab: { url: 'https://drive.google.com/drive?x=1' } });
  await settle();
  assert.equal(sent[0].url, 'https://drive.google.com/drive');
});
