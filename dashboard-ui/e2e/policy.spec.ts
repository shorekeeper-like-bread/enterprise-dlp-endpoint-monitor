import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { demo, login } from "./helpers";

test.describe.configure({ mode: "serial" });
let page: Page;
test.beforeAll(async ({ browser }) => { page = await login(browser, "policy_admin", "/policy"); });
test.afterAll(() => page.close());

const axe = async (what: string) => {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.map((v) => `${what}: ${v.id} ${v.nodes.map((n) => n.target).join(" ")}`)).toEqual([]);
};

test("luật chưa chạy thử đủ 14 ngày không bật khóa máy được", async () => {
  await expect(page.getByRole("table", { name: "Luật" }).getByText("R-GIT-01")).toBeVisible();
  await page.getByRole("button", { name: "R-GIT-01" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("radio", { name: /Khóa máy/ })).toBeDisabled();
  await expect(dialog.getByText(/Còn chạy thử tới/)).toBeVisible();
  await axe("hộp thoại luật");
});

test("sửa luật, phát hành, xem phiên bản", async () => {
  const dialog = page.getByRole("dialog");
  await dialog.getByText("Điều kiện khớp").click();
  await dialog.getByLabel("Khớp khi").fill("{ sai");
  await dialog.getByLabel("Trừ khi").focus();
  expect(await dialog.getByLabel("Khớp khi").evaluate((e: HTMLTextAreaElement) => e.validationMessage)).toContain("JSON chưa đúng");
  await dialog.getByLabel("Khớp khi").fill('{ "field": "destination_allowed", "eq": false }');
  await dialog.getByLabel("Điểm mỗi lần khớp").fill("65");
  await dialog.getByLabel("Lý do", { exact: true }).fill("Tăng điểm theo kết quả chạy thử");
  await dialog.getByRole("button", { name: "Lưu luật" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("1 luật đã sửa nhưng chưa phát hành")).toBeVisible();

  await page.getByRole("tab", { name: "Cấu hình" }).click();
  await axe("cấu hình");
  await page.getByLabel(/^Kho Git được phép/).fill("git.congty.vn\ngithub.com/cong-ty-that\n");
  await page.getByRole("checkbox", { name: /Tự khóa mềm/ }).check();
  await page.getByRole("button", { name: "Phát hành…" }).click();
  await dialog.getByRole("radio", { name: "Toàn bộ máy" }).check();
  await dialog.getByLabel("Lý do", { exact: true }).fill("Áp dụng danh sách kho Git thật");
  await dialog.getByRole("button", { name: "Phát hành", exact: true }).click();
  await expect(dialog.getByText("Cần số liên hệ trên màn hình khóa")).toBeVisible();
  await dialog.getByRole("button", { name: "Hủy" }).click();
  await page.getByLabel("Liên hệ trên màn hình khóa").fill("Hotline nội bộ 1900");
  await page.getByRole("button", { name: "Phát hành…" }).click();
  await dialog.getByRole("radio", { name: "Toàn bộ máy" }).check();
  await dialog.getByLabel("Lý do", { exact: true }).fill("Áp dụng danh sách kho Git thật");
  await dialog.getByRole("button", { name: "Phát hành", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("chưa phát hành")).toBeHidden();

  await page.getByRole("tab", { name: "Phát hành" }).click();
  await expect(page.getByRole("table", { name: "Các gói policy" }).getByText("100% số máy")).toBeVisible();
  await axe("phát hành");
  await page.reload();
  await page.getByRole("tab", { name: "Cấu hình" }).click();
  await expect(page.getByLabel(/^Kho Git được phép/)).toHaveValue("git.congty.vn\ngithub.com/cong-ty-that");
});

test("người phân tích chỉ xem được, người xem không thấy mục này", async ({ browser }) => {
  const analyst = await login(browser, "analyst", "/policy");
  await analyst.getByRole("button", { name: "R-USB-01" }).click();
  await expect(analyst.getByRole("dialog").getByRole("button", { name: "Lưu luật" })).toHaveCount(0);
  await expect(analyst.getByRole("button", { name: "Phát hành…" })).toHaveCount(0);
  await analyst.close();
  const viewer = await login(browser, "viewer");
  await expect(viewer.getByRole("link", { name: "Luật và policy" })).toHaveCount(0);
  await viewer.close();
});

test("mở rộng một bản cài và lấy lệnh gỡ cho máy mất mạng", async ({ browser }) => {
  const page = await login(browser, "policy_admin", "/policy?tab=packages");
  const table = page.getByRole("table", { name: "Các bản cài agent" });
  await expect(table.getByText("5% số máy")).toBeVisible();
  await page.getByRole("button", { name: "Đổi tỷ lệ bản cài 0.3.0" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("radio", { name: /^25%/ }).check();
  await dialog.getByLabel("Lý do", { exact: true }).fill("Nhóm thử chạy ổn sau hai ngày");
  await dialog.getByRole("button", { name: "Đổi tỷ lệ" }).click();
  await expect(dialog).toBeHidden();
  await expect(table.getByText("25% số máy")).toBeVisible();
  expect(await new AxeBuilder({ page }).analyze().then((r) => r.violations.map((v) => v.id))).toEqual([]);

  await page.goto(`/devices/${demo().offline.id}?tab=info`);
  await page.getByRole("button", { name: "Gỡ khi máy không nối được" }).click();
  await dialog.getByLabel("Lý do", { exact: true }).fill("Thu hồi máy để cấp cho người khác");
  await dialog.getByRole("button", { name: "Lấy lệnh gỡ" }).click();
  await expect(dialog.getByText(/^msiexec \/x dlp-agent\.msi UNINSTALL_TOKEN=\S{80,}$/)).toBeVisible();
  await page.close();

  const responder = await login(browser, "responder", `/devices/${demo().ok.id}?tab=info`);
  await expect(responder.getByRole("heading", { name: "Agent", exact: true })).toBeVisible();
  await expect(responder.getByRole("switch")).toHaveCount(0);
  await responder.close();
});
