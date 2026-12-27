// Chạy bằng `python scripts/dev.py ui e2e`: lệnh đó dựng sẵn dlp-demo với 1.000 máy.
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "e2e",
  timeout: 45_000,
  expect: { timeout: 10_000 },
  workers: 2,
  // Các test trong một bản demo dùng chung đội máy nên chạy lần lượt; hai bản demo thì độc lập.
  projects: [
    { name: "vai trò", testIgnore: "owner.spec.ts", workers: 1, use: { baseURL: "https://127.0.0.1:8454" } },
    { name: "có chủ", testMatch: "owner.spec.ts", workers: 1, use: { baseURL: "https://127.0.0.1:8455" } },
  ],
  reporter: [["list"]],
  use: { channel: process.env.PW_CHANNEL ?? "msedge", ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 }, locale: "vi-VN", timezoneId: "Asia/Ho_Chi_Minh", trace: "retain-on-failure" },
});
