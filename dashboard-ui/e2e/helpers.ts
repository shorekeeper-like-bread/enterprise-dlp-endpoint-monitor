import fs from "node:fs";

import { type Browser, expect, type Page } from "@playwright/test";

type Kind = "ok" | "partial" | "failed" | "slow" | "offline" | "xss" | "pending" | "lost" | "removed";
/** Máy đặc biệt mà dlp-demo dựng sẵn, xem server/cmd/dlp-demo. */
export const demo = () => JSON.parse(fs.readFileSync("e2e/.demo.json", "utf8")) as Record<Kind, { id: string; hostname: string }>;

export type Role = "viewer" | "analyst" | "responder" | "responder2" | "policy_admin" | "auditor";
const names: Record<Role, string> = { viewer: "Vũ Minh Khoa", analyst: "Trần Thu Hà", responder: "Lê Quốc Bảo", responder2: "Đỗ Hải Yến", policy_admin: "Phạm Gia Huy", auditor: "Hoàng Lan Anh" };

export async function login(browser: Browser, role: Role, path = "/") {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(path);
  await page.getByRole("link", { name: names[role] }).click();
  await expect(page.getByRole("navigation", { name: "Chính" })).toBeVisible();
  return page;
}

export async function lock(page: Page, kind: Kind, level = "Cô lập", path = "?tab=lock") {
  const d = demo()[kind];
  await page.goto(`/devices/${d.id}${path}`);
  await page.getByRole("button", { name: "Khóa máy", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText(level + ".").click();
  await dialog.getByLabel("Lý do", { exact: true }).fill("Kiểm thử tự động khóa máy");
  await dialog.getByRole("button", { name: "Khóa máy " + d.hostname }).click();
  return dialog;
}

export async function unlock(page: Page, kind: Kind) {
  await page.goto(`/devices/${demo()[kind].id}?tab=lock`);
  await page.getByRole("button", { name: "Mở khóa", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Kết luận điều tra").fill("Không phát hiện vi phạm nào");
  await dialog.getByLabel("Lý do", { exact: true }).fill("Kết thúc kiểm thử tự động");
  await dialog.getByRole("button", { name: "Mở khóa", exact: true }).click();
  return dialog;
}
