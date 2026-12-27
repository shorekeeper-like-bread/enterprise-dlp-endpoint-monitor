import { expect, type Page, test } from "@playwright/test";

import { demo, lock, login, unlock } from "./helpers";

let page: Page;
// Mỗi người chỉ khóa được 4 máy khác nhau trong một giờ, nên máy offline do người thứ hai khóa.
let second: Page;
test.beforeAll(async ({ browser }) => {
  page = await login(browser, "responder");
  second = await login(browser, "responder2");
});
test.afterAll(async () => { await page.close(); await second.close(); });

test("APPLIED: chỉ nói đã khóa sau khi máy ACK, rồi mở khóa được", async () => {
  const dialog = await lock(page, "ok");
  await expect(dialog.getByText(/Đang gửi lệnh…|Máy đã nhận, đang khóa…/)).toBeVisible();
  await expect(dialog.locator("[data-state=APPLIED]")).toBeVisible();
  await expect(dialog.getByText(/^Đã khóa lúc \d\d:\d\d:\d\d \([\d,]+ giây\)$/)).toBeVisible();
  await expect(dialog.getByText("Giới hạn mạng", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Đóng" }).click();
  await expect(page.getByText("Đang cô lập", { exact: true })).toBeVisible();

  const open = await unlock(page, "ok");
  await expect(open.getByText(/^Đã mở khóa lúc/)).toBeVisible();
  await open.getByRole("button", { name: "Đóng" }).click();
  await expect(page.getByText("Không khóa", { exact: true })).toBeVisible();
});

test("PARTIAL: nói rõ phần nào chưa khóa được, thử lại được", async () => {
  const dialog = await lock(page, "partial");
  await expect(dialog.locator("[data-state=PARTIAL]")).toBeVisible();
  await expect(dialog.getByText(/khóa được một phần.*Chưa được: khóa màn hình/)).toBeVisible();
  await expect(dialog.getByText(/^Đã khóa lúc/)).toHaveCount(0);
  await dialog.getByRole("button", { name: "Thử lại" }).click();
  await expect(dialog.getByRole("button", { name: "Khóa máy " + demo().partial.hostname })).toBeEnabled();
});

test("FAILED: hiện lý do của máy", async () => {
  const dialog = await lock(page, "failed", "Khóa mềm");
  await expect(dialog.locator("[data-state=FAILED]")).toBeVisible();
  await expect(dialog.getByText(/Không khóa được\. .*Không ghi được trạng thái khóa/)).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Thử lại" })).toBeVisible();
});

test("DELIVERED quá 10 giây chuyển thành cảnh báo rồi mới tới APPLIED", async () => {
  const dialog = await lock(page, "slow");
  await expect(dialog.getByText("Máy đã nhận, đang khóa…")).toBeVisible();
  await expect(dialog.getByText(/quá 10 giây chưa xác nhận/)).toBeVisible({ timeout: 13_000 });
  await expect(dialog.getByText(/^Đã khóa lúc/)).toHaveCount(0);
  await expect(dialog.getByText(/^Đã khóa lúc/)).toBeVisible({ timeout: 15_000 });
});

test("PENDING khi offline, lệnh sau thay lệnh trước, hủy được", async () => {
  const first = await lock(second, "offline", "Khóa mềm");
  await expect(first.getByText(/Máy đang offline\. Lệnh sẽ chạy ngay khi máy kết nối lại, hết hạn/)).toBeVisible();
  await first.getByRole("button", { name: "Đóng" }).click();
  await expect(second.getByText("Chờ máy xác nhận khóa")).toBeVisible();

  const next = await lock(second, "offline");
  await expect(next.locator("[data-state=PENDING]")).toBeVisible();
  await next.getByRole("button", { name: "Hủy lệnh" }).click();
  await expect(next.getByText("Đã hủy lệnh.")).toBeVisible();
  await next.getByRole("button", { name: "Đóng" }).click();
  await expect(second.getByText("Đã bị thay bằng lệnh mới hơn hoặc bằng mã khôi phục.")).toBeVisible();
});

test("EXPIRED: nói rõ lệnh đã hết hạn", async () => {
  await second.route(/\/lock-commands\/[0-9a-f-]+$/, async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, json: { ...(await r.json()), state: "EXPIRED", ack: null } });
  });
  const dialog = await lock(second, "offline");
  await expect(dialog.getByText("Lệnh hết hạn trước khi máy kết nối lại.")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Thử lại" })).toBeVisible();
  await second.unrouteAll();
});

test("lý do dưới 10 ký tự thì chưa gửi được", async () => {
  await page.goto(`/devices/${demo().ok.id}`);
  await page.getByRole("button", { name: "Khóa máy", exact: true }).click();
  const send = page.getByRole("dialog").getByRole("button", { name: /^Khóa máy DEV/ });
  await expect(send).toBeDisabled();
  await page.getByLabel("Lý do", { exact: true }).fill("ngắn");
  await expect(send).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("hết hạn xác thực: đăng nhập lại ở cửa sổ phụ, nội dung đã điền còn nguyên", async () => {
  let refused = 0;
  await page.route(/\/devices\/[^/]+\/lock-commands$/, (route) =>
    route.request().method() === "POST" && !refused++
      ? route.fulfill({ status: 403, json: { error: { code: "step_up_required", message: "Cần xác thực lại." } } })
      : route.continue());
  const popup = page.waitForEvent("popup");
  const dialog = await lock(page, "ok", "Khóa mềm");
  await (await popup).getByRole("link", { name: "Lê Quốc Bảo" }).click();
  await expect(dialog.getByText(/^Đã khóa lúc/)).toBeVisible();
  expect(refused).toBe(2);
  await page.unrouteAll();
  await expect((await unlock(page, "ok")).getByText(/^Đã mở khóa lúc/)).toBeVisible();
});

test("mã khôi phục chỉ hiện sau khi xác minh", async () => {
  await page.goto(`/devices/${demo().ok.id}?tab=lock`);
  await page.getByRole("button", { name: "Cấp mã mở khóa offline" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Mã thử thách trên màn hình khóa").fill("7k3m-9xqa");
  await dialog.getByLabel("Lý do", { exact: true }).fill("Máy mất mạng, đã gọi số nội bộ");
  await expect(dialog.getByRole("button", { name: "Cấp mã" })).toBeDisabled();
  await dialog.getByLabel(/Đã gọi lại số nội bộ/).check();
  await dialog.getByRole("button", { name: "Cấp mã" }).click();
  await expect(dialog.getByRole("status")).toHaveText(/^[0-9A-HJKMNP-TV-Z]{10}$/);
});

test("khóa từ 5 máy cần người thứ hai duyệt", async ({ browser }) => {
  await page.goto("/devices?q=DEV-10");
  for (let i = 10; i < 16; i++) await page.getByRole("checkbox", { name: `Chọn DEV-10${i}` }).check();
  await page.getByRole("button", { name: "Khóa 6 máy" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Lý do", { exact: true }).fill("Nghi lộ khóa bí mật hàng loạt");
  await dialog.getByRole("button", { name: "Khóa 6 máy" }).click();
  await expect(dialog.getByRole("alert")).toContainText(/duyệt/);
  const rest = dialog.getByRole("button", { name: /^Khóa (\d+ máy|máy DEV)/ });
  await expect(rest).toBeEnabled();

  const other = await login(browser, "responder2", "/devices");
  await other.getByRole("button", { name: "Duyệt khóa hàng loạt" }).click();
  await other.getByLabel("Người được duyệt").selectOption({ label: "Lê Quốc Bảo" });
  await other.getByLabel("Lý do", { exact: true }).fill("Đã trao đổi qua điện thoại");
  await other.getByRole("button", { name: "Duyệt", exact: true }).click();
  await expect(other.getByText(/Đã duyệt, có hiệu lực tới/)).toBeVisible();
  await other.close();

  await rest.click();
  await expect(dialog.locator("[data-state=APPLIED]")).toHaveCount(6);
});
