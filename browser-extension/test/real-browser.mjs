// Chạy extension trong Edge và Chrome thật (headless, hồ sơ tạm, không đăng ký gì vào máy):
//   node browser-extension/test/real-browser.mjs
//   node real-browser.mjs --agent <thư mục extension> <edge|chrome> <file để upload>
// Dạng thứ hai chạy trong máy ảo có cài agent: mở 20 trang thật, chọn file, chờ agent nhận hết.
// Dạng thứ nhất: không có native host nên mọi tin nằm lại trong hàng đợi storage.session; test đọc thẳng hàng đợi đó.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const [mode, extension, only, upload] = process.argv.slice(2);
const AGENT = mode === '--agent';
const SRC = AGENT ? extension : fileURLToPath(new URL('../src', import.meta.url));
const BROWSERS = {
  edge: process.env.EDGE_BIN ?? 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  chrome: process.env.CHROME_BIN ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe',
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(what, probe) {
  for (let i = 0; i < 100 * (AGENT ? 6 : 1); i++) {
    const v = await probe();
    if (v) return v;
    await sleep(100);
  }
  throw new Error(`chờ quá lâu: ${what}`);
}

function devtools(child) {
  const [out, input] = [child.stdio[3], child.stdio[4]];
  const waiting = new Map();
  let id = 0;
  let buffer = '';
  input.setEncoding('utf8').on('data', (chunk) => {
    const parts = (buffer + chunk).split('\0');
    buffer = parts.pop();
    for (const p of parts) {
      const m = JSON.parse(p);
      const w = waiting.get(m.id);
      if (!w) continue;
      waiting.delete(m.id);
      m.error ? w.reject(new Error(m.error.message)) : w.resolve(m.result);
    }
  });
  return (method, params = {}, sessionId) => new Promise((resolve, reject) => {
    waiting.set(++id, { resolve, reject });
    out.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
  });
}

async function check(name, exe, base, files) {
  const profile = await mkdtemp(path.join(tmpdir(), 'dlp-ext-'));
  const child = spawn(exe, ['--headless=new', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging', '--no-first-run', '--no-default-browser-check',
    '--disable-sync', '--disable-background-networking', '--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable',
    // Tên miền ngân hàng trỏ về server giả: trang thật chặn trình duyệt tự động.
    `--host-resolver-rules=MAP www.vietcombank.com.vn ${new URL(base).host}`, `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
  const exited = new Promise((r) => child.once('exit', r));
  try {
    const send = devtools(child);
    const { id } = await send('Extensions.loadUnpacked', { path: SRC });
    const attach = async (match) => {
      const target = await until('target', async () => (await send('Target.getTargets')).targetInfos.find(match));
      return (await send('Target.attachToTarget', { targetId: target.targetId, flatten: true })).sessionId;
    };
    const worker = await attach((t) => t.type === 'service_worker' && t.url.includes(id));
    const page = await attach((t) => t.type === 'page');
    const evaluate = async (session, expression) => {
      const { result, exceptionDetails: e } = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, session);
      if (e) throw new Error(e.exception?.description ?? e.text); // không thì hàng đợi đọc hỏng trông như đã gửi hết
      return result.value;
    };
    // Trang mở trước lúc này thì extension vừa nạp chưa kịp nghe.
    await until('extension sẵn sàng', () => evaluate(worker, `typeof serial === 'function' && !!chrome.storage`).catch(() => false));
    const queue = async () => (await evaluate(worker, `chrome.storage.session.get('queue').then((v) => v.queue ?? [])`)) ?? [];

    const pick = async () => {
      // Hộp thoại của hệ điều hành không bấm được khi chạy ngầm, nên trả thẳng handle thật từ kho riêng của trang.
      await send('Page.enable', {}, page);
      await send('Page.addScriptToEvaluateOnNewDocument', { source: `
        const folder = async () => {
          const root = await navigator.storage.getDirectory();
          const dir = await root.getDirectoryHandle('du-an', { create: true });
          const w = await (await dir.getFileHandle('main.go', { create: true })).createWritable();
          await w.write('package main');
          await w.close();
          return dir;
        };
        window.showDirectoryPicker = folder;
        window.showOpenFilePicker = async () => [await (await folder()).getFileHandle('main.go')];
        addEventListener('dlp-channel', () => { window.leaked = true; });
      ` }, page);
      await send('Page.navigate', { url: `${base}/chon?token=mat-khau-gia-21` }, page);
      await until('trang chọn', () => evaluate(page, `document.readyState === 'complete' && location.pathname === '/chon'`));
      const got = await evaluate(page, `(async () => {
        const [h] = await showOpenFilePicker();
        const text = await (await h.getFile()).text();
        return text + '|' + (await showDirectoryPicker()).name;
      })()`);
      assert.equal(got, 'package main|du-an');
    };
    // Thả một thư mục thật trên đĩa, bằng sự kiện chuột của chính trình duyệt.
    const drop = async (folder) => {
      await evaluate(page, `for (const n of ['dragenter', 'dragover', 'drop']) document.addEventListener(n, (e) => e.preventDefault())`);
      for (const type of ['dragEnter', 'dragOver', 'drop']) {
        await send('Input.dispatchDragEvent', { type, x: 50, y: 50, data: { items: [], files: [folder], dragOperationsMask: 1 } }, page);
      }
    };

    if (AGENT) {
      await evaluate(worker, `globalThis.uploads = 0; chrome.runtime.onMessage.addListener((m) => { if (m.type === 'upload') uploads++; })`);
      const go = async (url) => {
        await send('Page.navigate', { url }, page);
        await until(url, () => evaluate(page, `document.readyState === 'complete' && location.href.startsWith(${JSON.stringify(url.split('?')[0])})`));
      };
      for (let i = 0; i < 19; i++) await go(`https://example.com/${name}-${i}?token=mat-khau-gia-${i}`);
      await go('http://www.vietcombank.com.vn/?token=mat-khau-gia-19');
      await go(`${base}/tai-len?token=mat-khau-gia-20`);
      await send('DOM.enable', {}, page);
      const doc = await send('DOM.getDocument', {}, page);
      const input = await send('DOM.querySelector', { nodeId: doc.root.nodeId, selector: 'input' }, page);
      await send('DOM.setFileInputFiles', { nodeId: input.nodeId, files }, page);
      await pick();
      await drop(dir);
      await drop(many);
      // Trang đọc thư mục lớn mất vài giây; đóng trình duyệt trước đó thì mất tin.
      await until('5 lượt chọn file', () => evaluate(worker, 'uploads === 5'));
      // Lần đầu mở trình duyệt, extension có thể mất nhiều giây mới xử lý sự kiện đầu tiên: hàng đợi rỗng lúc đó là chưa làm gì.
      // Xếp thêm một việc vào cuối `serial` để chờ mọi sự kiện trước nó xong.
      await evaluate(worker, 'serial(() => {}).then(() => true)');
      assert.ok(await evaluate(worker, `chrome.storage.session.get().then((v) => Object.keys(v).some((k) => k.startsWith('tab')))`), 'extension không thấy trang nào');
      await until('agent nhận hết', async () => (await queue()).length === 0);
      console.log(`XONG ${name}`);
      await send('Browser.close').catch(() => {});
      return;
    }
    await until('tin chào', async () => (await queue()).some((m) => m.type === 'hello'));
    for (let i = 0; i < 20; i++) {
      await send('Page.navigate', { url: `${base}/trang-${i}?token=mat-khau-gia-${i}#x` }, page);
      await until(`trang ${i}`, () => evaluate(page, `document.readyState === 'complete' && location.pathname === '/trang-${i}'`));
    }
    const visits = await until('20 lượt', async () => {
      const v = (await queue()).filter((m) => m.type === 'visit' && !m.active_s);
      return v.length >= 20 && v;
    });
    assert.deepEqual(visits.map((v) => v.url), Array.from({ length: 20 }, (_, i) => `${base}/trang-${i}`));

    await send('DOM.enable', {}, page);
    const { root } = await send('DOM.getDocument', {}, page);
    const { nodeId } = await send('DOM.querySelector', { nodeId: root.nodeId, selector: 'input' }, page);
    await send('DOM.setFileInputFiles', { nodeId, files }, page);
    const upload = await until('upload', async () => (await queue()).find((m) => m.type === 'upload'));
    assert.deepEqual({ browser: upload.browser, url: upload.url, how: upload.how, files: upload.files },
      { browser: name, url: `${base}/trang-19`, how: 'input', files: [{ name: 'a.rs', size: 9 }] });
    assert.ok(!JSON.stringify(await queue()).includes('mat-khau-gia'), 'lộ query string');

    await pick();
    const picked = await until('hộp chọn kiểu mới', async () => {
      const v = (await queue()).filter((m) => m.type === 'upload' && m.how !== 'input');
      return v.length >= 2 && v;
    });
    assert.deepEqual(picked.map((m) => [m.how, m.url, m.files]).sort(),
      [['folder_picker', `${base}/chon`, [{ name: 'main.go', size: 12 }]], ['picker', `${base}/chon`, [{ name: 'main.go', size: 12 }]]]);
    assert.ok(!JSON.stringify(await queue()).includes('package main'), 'lộ nội dung file');

    await drop(dir);
    const dropped = await until('thả thư mục', async () => (await queue()).find((m) => m.how === 'drop'));
    assert.deepEqual(dropped.files.sort((a, b) => a.size - b.size), [{ name: 'a.rs', size: 9 }, { name: 'b.py', size: 11 }]);
    const { product } = await send('Browser.getVersion');
    console.log(`ĐẠT ${name} (${product}): 20 lượt, 4 kiểu upload, không lộ query và nội dung`);
    await send('Browser.close').catch(() => {});
  } finally {
    await Promise.race([exited, sleep(5000)]);
    child.kill();
    await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
}

const dir = await mkdtemp(path.join(tmpdir(), 'dlp-up-'));
await writeFile(path.join(dir, 'a.rs'), 'fn a() {}');
await mkdir(path.join(dir, 'con'));
await writeFile(path.join(dir, 'con', 'b.py'), 'print(1234)');
// Tên dài có dấu: tin gửi agent phải to như khi người ta thả một thư mục thật.
const many = await mkdtemp(path.join(tmpdir(), 'dlp-nhieu-'));
if (AGENT) await Promise.all(Array.from({ length: 500 }, (_, i) => writeFile(path.join(many, `${'Báo cáo thiết kế '.repeat(8)}${i}.rs`), 'x')));
const server = http.createServer((_, res) => res.setHeader('content-type', 'text/html').end('<title>t</title><input type=file>'));
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
const results = await Promise.allSettled(Object.entries(BROWSERS).filter(([n]) => !AGENT || n === only)
  .map(([n, exe]) => check(n, exe, base, [AGENT ? upload : path.join(dir, 'a.rs')])));
server.closeAllConnections();
server.close();
for (const d of [dir, many]) await rm(d, { recursive: true, force: true });
for (const r of results) if (r.status === 'rejected') console.error('TRƯỢT', r.reason);
process.exitCode = results.some((r) => r.status === 'rejected') ? 1 : 0;
