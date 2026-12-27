// Đo độ trễ live với agent thật: `python scripts/acceptance.py live` chạy file này rồi đổi cửa sổ trong máy ảo.
// Máy ảo báo qua TCP ngay lúc cửa sổ đổi, nên hai đầu dùng chung đồng hồ của máy này.
//   node e2e/vm-live.mjs <URL dashboard> <device_id> <cổng TCP> <số lần>
import net from "node:net";
import { chromium } from "@playwright/test";

const [base, device, port, want] = process.argv.slice(2);
const changes = [];
const browser = await chromium.launch({ channel: process.env.PW_CHANNEL ?? "msedge" });
const page = await browser.newPage({ ignoreHTTPSErrors: true });
await page.goto(`${base}/auth/login`);
await page.goto(`${page.url()}&sub=responder`);
await page.goto(`${base}/devices/${device}`);
await page.exposeFunction("changed", (at) => changes.push(at));
const label = page.getByRole("region", { name: "Ứng dụng đang dùng" }).locator("p").first();
await label.filter({ hasNotText: /Đang chờ|không có tín hiệu/ }).waitFor({ timeout: 60_000 });
await page.evaluate(() => {
  const box = document.querySelector("section[aria-label='Ứng dụng đang dùng']");
  let last = box.querySelector("p").textContent;
  new MutationObserver(() => {
    const text = box.querySelector("p")?.textContent;
    if (text !== last) { last = text; window.changed(Date.now()); }
  }).observe(box, { subtree: true, childList: true, characterData: true });
});

const signals = [];
const server = net.createServer((s) => s.setNoDelay().on("data", (d) => { for (const _ of d) signals.push(Date.now()); }).on("error", () => {}));
await new Promise((r) => server.listen(Number(port), "127.0.0.1", r));
console.log("SẴN SÀNG");
for (let i = 0; i < 3000 && signals.length < Number(want); i++) await new Promise((r) => setTimeout(r, 100));
await new Promise((r) => setTimeout(r, 4000));
const delays = signals.map((s, i) => (changes.find((c) => c >= s && c < (signals[i + 1] ?? Infinity)) ?? Infinity) - s).sort((a, b) => a - b);
console.log(JSON.stringify({ signals: signals.length, delays: delays.filter(Number.isFinite), missed: delays.filter((d) => !Number.isFinite(d)).length }));
await browser.close();
server.close();
process.exit(0);
