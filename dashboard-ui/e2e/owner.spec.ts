import fs from "node:fs";

import AxeBuilder from "@axe-core/playwright";
import { type Browser, expect, type Page, test } from "@playwright/test";

// Bản demo đã có chủ: một chủ, một trưởng phòng Backend và Mobile, 40 máy cùng vài máy vừa cài.
test.describe.configure({ mode: "serial" });
const names = { chu: "Nguyễn Minh Quân", ha: "Trần Thu Hà" };

async function enter(browser: Browser, who: keyof typeof names, n = 0) {
  const { codes } = JSON.parse(fs.readFileSync("e2e/.owner.json", "utf8")) as { codes: Record<string, string[]> };
  const page = await (await browser.newContext()).newPage();
  await page.goto("/?code=" + codes[who]![n]);
  await page.getByRole("button", { name: "Kích hoạt máy này" }).click();
  await page.getByRole("link", { name: names[who] }).click();
  await expect(page.getByRole("navigation", { name: "Chính" })).toBeVisible();
  return page;
}
const axe = async (p: Page, what: string) => {
  await p.evaluate(() => Promise.allSettled(document.getAnimations().map((x) => x.finished))); // đang mờ dần thì axe đo sai độ tương phản
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.map((v) => `${what}: ${v.id} ${v.nodes.map((n) => n.target).join(" ")}`)).toEqual([]);
};

let page: Page;
test.afterAll(() => page?.close());

test("máy lạ chỉ thấy ô nhập mã, mã sai không vào được", async ({ browser }) => {
  const stranger = await (await browser.newContext()).newPage();
  for (const path of ["/", "/devices", "/auth/login"]) {
    expect((await stranger.goto(path))!.status()).toBe(403);
    await expect(stranger.getByRole("heading", { name: "Máy này chưa được cấp quyền" })).toBeVisible();
    expect(await stranger.locator("script").count()).toBe(0);
  }
  await axe(stranger, "trang nhập mã");
  await stranger.getByLabel("Mã kích hoạt máy").fill("AAAA-BBBB-CCCC");
  await stranger.getByRole("button", { name: "Kích hoạt máy này" }).click();
  await expect(stranger.getByRole("alert")).toContainText("Mã không đúng");
  await stranger.close();
});

test("chủ thấy mọi mục và mọi phòng ban", async ({ browser }) => {
  page = await enter(browser, "chu");
  await expect(page.getByRole("navigation", { name: "Chính" }).getByRole("link")).toHaveText(["Tổng quan", "Thiết bị", "Sự cố", "Nhật ký", "Luật và policy", "Máy và nhân viên", "Quyền truy cập", "Nhật ký quản trị"]);
  await page.goto("/devices");
  await expect(page.getByRole("group", { name: "Phòng ban" }).getByRole("button")).toHaveText([/^Mọi phòng ban/, /^Backend/, /^Dữ liệu/, /^Hạ tầng/, /^Kế toán/, /^Mobile/, /^QA/]);
});

test("máy vừa cài tự hiện, chủ sửa trên dòng rồi xác nhận một lượt", async () => {
  await page.goto("/enroll");
  const table = page.getByRole("table", { name: "Máy mới cài" });
  await expect(table.getByRole("row", { name: /LAPTOP-7Q2M4/ })).toContainText("HP ProBook 450 G10");
  await expect(page.getByLabel("Tên nhân viên dùng LAPTOP-7Q2M4")).toHaveValue("Phan Thị Mai");
  await expect(page.getByLabel("Phòng ban của LAPTOP-7Q2M4")).toHaveValue("Kế toán");
  await axe(page, "máy mới cài");
  const go = page.getByRole("button", { name: "Xác nhận 4 máy" });
  // Máy cài lại Windows thì xác nhận gộp được; trùng serial với máy đang chạy thì không.
  const again = table.getByRole("row", { name: /DESKTOP-CAILAI/ });
  await expect(again).toContainText("Máy cài lại, thay cho DEV-0210");
  await expect(again.getByRole("checkbox")).toBeChecked();
  const clash = table.getByRole("row", { name: /DESKTOP-TRUNG/ });
  await expect(clash).toContainText("Cần xem lại, trùng với DEV-0142");
  await expect(clash.getByRole("checkbox")).toBeDisabled();
  await expect(go).toBeDisabled(); // chưa ai xác nhận nhân viên đã được thông báo
  await page.getByLabel("Phòng ban của LAPTOP-7Q2M4").fill("Tài chính");
  await page.getByRole("checkbox", { name: /đã được thông báo và ký nhận/ }).check();
  await go.click();
  await expect(table.getByRole("row", { name: /LAPTOP-7Q2M4/ })).toHaveCount(0);
  await expect(table.getByRole("row")).toHaveCount(3); // dòng đầu, máy chưa có ai đăng nhập và máy trùng serial

  await table.getByRole("button", { name: "Điền tay" }).click();
  const dialog = page.getByRole("dialog");
  await axe(page, "hộp thoại xác nhận máy");
  await dialog.getByLabel("Tài khoản nhân viên").fill("CONGTY\\kho");
  await dialog.getByRole("textbox", { name: "Tên nhân viên" }).fill("Tổ kho");
  await dialog.getByRole("checkbox", { name: /ký nhận/ }).check();
  await dialog.getByRole("button", { name: "Xác nhận", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(table.getByRole("row", { name: /PC-KHO-02/ })).toHaveCount(0);
  await page.goto("/enroll?tab=all&dept=" + encodeURIComponent("Tài chính"));
  await expect(page.getByRole("table", { name: "Máy đang giám sát" }).getByRole("row", { name: /LAPTOP-7Q2M4/ })).toContainText("Phan Thị Mai");
  await expect(page.getByRole("link", { name: "Phan Thị Mai", exact: true })).toBeVisible(); // máy mang luôn tên nhân viên
});

test("máy cài lại thay bản ghi cũ, máy trùng serial với máy đang chạy bị từ chối", async () => {
  await page.goto("/enroll?tab=all&q=DEV-0210");
  await expect(page.getByRole("table", { name: "Máy đang giám sát" }).getByRole("row", { name: /DEV-0210/ })).toHaveCount(0);
  await page.goto("/enroll?tab=all&q=DESKTOP-CAILAI");
  await expect(page.getByRole("row", { name: /DESKTOP-CAILAI/ })).toBeVisible();
  await page.goto("/devices?status=retired&q=DEV-0210"); // bản ghi cũ vẫn mở xem được
  await expect(page.getByText("DEV-0210").first()).toBeVisible();

  await page.goto("/enroll?tab=new");
  await page.getByRole("row", { name: /DESKTOP-TRUNG/ }).getByRole("button", { name: "Chi tiết" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Máy này đã có trong danh sách: DEV-0142");
  await expect(dialog).toContainText("vẫn đang gửi tín hiệu");
  await expect(dialog).not.toContainText("Xác nhận thì bản ghi cũ tự nghỉ");
  await axe(page, "hộp thoại máy trùng serial");
  await dialog.getByRole("button", { name: "Xác nhận", exact: true }).click();
  await expect(dialog).toContainText("có thể là hai máy khác nhau. Kiểm tra lại");
  await dialog.getByRole("button", { name: /Từ chối máy này/ }).click();
  await expect(page.getByRole("dialog").getByRole("radio", { name: /Cho nghỉ hẳn/ })).toBeChecked();
  await page.getByRole("dialog").getByRole("button", { name: "Hủy" }).click();
});

test("máy có người khác đăng nhập thì báo và đổi nhân viên bằng một lần bấm", async () => {
  await page.goto("/enroll?tab=all&q=DEV-0118");
  const row = page.getByRole("row", { name: /DEV-0118/ });
  await expect(row.getByTitle("Khác với nhân viên được ghi cho máy này")).toHaveText("CONGTY\\khach");
  await row.getByRole("button", { name: "Sửa DEV-0118" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Dùng tài khoản này" }).click();
  await expect(dialog.getByRole("textbox", { name: "Tên nhân viên" })).toHaveValue("Tài khoản khách");
  await dialog.getByRole("checkbox", { name: /ký nhận/ }).check();
  await dialog.getByRole("button", { name: "Lưu" }).click();
  await expect(row).toContainText("Tài khoản khách");
  await expect(row.getByTitle("Khác với nhân viên được ghi cho máy này")).toHaveCount(0);
});

test("chủ đổi tên máy thành tên nhân viên, tên mới hiện ở mọi trang", async () => {
  await page.goto("/enroll?tab=all&q=DEV-1009");
  const row = page.getByRole("row", { name: /DEV-1009/ });
  await expect(row).toContainText(/\d+ GB, \d+/);
  // Mọi cột và nút phải nằm trong màn hình, không phải cuộn ngang mới thấy.
  expect(await row.evaluate((r) => { const right = r.getBoundingClientRect().right; for (let e = r.parentElement; e; e = e.parentElement) if (e.scrollWidth > e.clientWidth + 1) return `${e.className}: ${e.scrollWidth} > ${e.clientWidth}`; return right <= innerWidth; })).toBe(true);
  await row.getByRole("button", { name: "Đổi tên DEV-1009" }).click();
  const dialog = page.getByRole("dialog");
  await axe(page, "hộp thoại đổi tên");
  await dialog.getByRole("button", { name: /^Dùng tên nhân viên/ }).click();
  const name = await dialog.getByLabel("Tên hiển thị").inputValue();
  await dialog.getByRole("button", { name: "Lưu tên" }).click();
  await expect(row.getByRole("link", { name, exact: true })).toBeVisible();
  await row.getByRole("link", { name, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(new RegExp(`^${name} DEV-1009`));
  await page.getByRole("tab", { name: "Thiết bị" }).click();
  const hardware = page.getByRole("tabpanel");
  for (const text of ["CPU", "RAM", "512 GB", "Windows 11 Pro 24H2"]) await expect(hardware).toContainText(text);
  await page.goto("/admin-log");
  await expect(page.getByRole("row", { name: /Đổi tên máy/ }).first()).toContainText(name);
  // Để trống thì về lại tên trong Windows.
  await page.goto("/enroll?tab=all&q=DEV-1009");
  await row.getByRole("button", { name: "Đổi tên DEV-1009" }).click();
  await dialog.getByLabel("Tên hiển thị").fill("");
  await dialog.getByRole("button", { name: "Lưu tên" }).click();
  await expect(row.getByRole("link", { name: "DEV-1009" })).toBeVisible();
});

test("tạo mã cài rồi tải file cài cho máy nhân viên", async () => {
  await page.goto("/enroll");
  await page.getByRole("button", { name: "Tạo mã cài" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Phòng ban").fill("Kế hoạch");
  await dialog.getByRole("button", { name: "Tạo mã", exact: true }).click();
  const file = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Tải file cài" }).click();
  await axe(page, "tải file cài");
  const got = await file;
  expect(got.suggestedFilename()).toBe("cai-dat-ke-hoach.cmd");
  const script = fs.readFileSync(await got.path(), "utf8");
  expect(script).toMatch(/^@echo off\r\n/);
  expect(script).toMatch(/msiexec\.exe" \/i "%MSI%" .*SERVER_ADDR=\S+ .*ENROLL_TOKEN=\S{20,}\r\n/);
  await dialog.getByRole("button", { name: "Xong" }).click();
});

test("mã cài: tạo, xem đã dùng, hủy", async () => {
  await page.goto("/enroll?tab=codes");
  const codes = page.getByRole("region", { name: "Mã cài" });
  await expect(codes.getByRole("row", { name: /Kế toán/ })).toContainText("1 / 50 máy");
  await axe(page, "mã cài");
  await codes.getByRole("row", { name: /Kế toán/ }).getByRole("button", { name: "Hủy…" }).click();
  await codes.getByRole("button", { name: "Hủy mã này" }).click();
  await expect(codes.getByRole("row", { name: /Kế toán/ })).toHaveCount(0);
});

test("chủ thêm người xem và nhận đường dẫn dùng một lần", async ({ browser }) => {
  await page.goto("/access");
  await axe(page, "quyền truy cập");
  await page.getByRole("button", { name: "Thêm người xem" }).click();
  const dialog = page.getByRole("dialog");
  await axe(page, "thêm người xem");
  await dialog.getByLabel("Tên", { exact: true }).fill("Đỗ Hải Yến");
  await dialog.getByLabel("Email công ty").fill("yen@congty.vn");
  await dialog.getByLabel("Máy sẽ dùng").fill("Laptop của Yến");
  await expect(dialog.getByRole("button", { name: "Thêm và lấy mã" })).toBeDisabled(); // chưa chọn phòng ban
  await dialog.getByRole("checkbox", { name: "QA" }).check();
  await dialog.getByRole("button", { name: "Thêm và lấy mã" }).click();
  const link = await dialog.getByLabel("Đường dẫn", { exact: true }).textContent();
  await axe(page, "mã mở trang");
  await dialog.getByRole("button", { name: "Xong" }).click();
  await expect(page.getByRole("region", { name: "Đỗ Hải Yến" })).toContainText("Chưa nhập mã");

  const guest = await (await browser.newContext()).newPage();
  await guest.goto(link!);
  await guest.getByRole("button", { name: "Kích hoạt máy này" }).click();
  // Đúng máy nhưng đăng nhập bằng tài khoản khác thì bị chặn.
  await guest.getByRole("link", { name: names.ha }).click();
  await expect(guest.getByRole("heading", { name: "Chưa vào được" })).toBeVisible();
  await guest.close();

  await page.getByRole("region", { name: "Đỗ Hải Yến" }).getByRole("button", { name: "Sửa" }).click();
  await dialog.getByRole("button", { name: "Khóa tài khoản" }).click();
  await expect(page.getByRole("region", { name: "Đỗ Hải Yến" })).toContainText("Đã khóa");
});

test("người được thêm chỉ thấy phòng của mình, thu hồi máy là ra ngay", async ({ browser }) => {
  const guest = await enter(browser, "ha");
  await expect(guest.getByRole("navigation", { name: "Chính" }).getByRole("link")).toHaveText(["Tổng quan", "Thiết bị", "Sự cố", "Nhật ký"]);
  await guest.goto("/devices");
  await expect(guest.getByRole("group", { name: "Phòng ban" }).getByRole("button")).toHaveText([/^Mọi phòng ban/, /^Backend/, /^Mobile/]);
  await expect(guest.getByRole("button", { name: "Khóa", exact: true })).toHaveCount(0);
  await guest.goto("/");
  await expect(guest.getByText("Máy của phòng Backend, Mobile")).toBeVisible();
  await axe(guest, "tổng quan của người được thêm");

  await page.goto("/access");
  await page.getByRole("button", { name: "Thu hồi Laptop của Hà của Trần Thu Hà" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Thu hồi" }).click();
  await expect(page.getByRole("region", { name: names.ha })).toContainText("Chưa có máy nào");
  await guest.goto("/devices");
  await expect(guest.getByRole("heading", { name: "Máy này chưa được cấp quyền" })).toBeVisible();
  await guest.close();
});

test("có sự cố mới thì hiện thông báo nổi và đếm ở chuông", async () => {
  let fresh = false;
  await page.route("**/api/v1/incidents?status=open", async (r) => {
    const res = await r.fetch();
    const body = await res.json();
    if (fresh) body.items.unshift({ ...body.items[0], id: "01a2a435-0000-7000-8000-000000000001", hostname: "DEV-1010", summary: "git.push", opened_at: new Date().toISOString() });
    await r.fulfill({ response: res, json: body });
  });
  await page.goto("/");
  const bell = page.getByRole("button", { name: /^Cảnh báo/ });
  await expect(bell).toHaveAccessibleName(/chưa xem/);
  await bell.click();
  await expect(page.getByRole("dialog", { name: "Cảnh báo" }).getByRole("link").first()).toBeVisible();
  await axe(page, "bảng cảnh báo");
  await page.keyboard.press("Escape");
  await expect(bell).toHaveAccessibleName("Cảnh báo");
  fresh = true;
  const toast = page.getByRole("region", { name: "Cảnh báo mới" });
  await expect(toast).toContainText("DEV-1010", { timeout: 20_000 });
  await expect(bell).toHaveAccessibleName("Cảnh báo, 1 mục chưa xem");
  await axe(page, "thông báo nổi");
  await toast.getByRole("button", { name: /^Đóng/ }).press("Enter");
  await expect(toast).toBeHidden();
  await expect(bell).toBeFocused();
  await page.unrouteAll();
});

test("bật cho phép gỡ thì máy nhận ngay, tắt thì chặn lại", async () => {
  await page.goto("/enroll?tab=all&q=DEV-1012");
  await page.getByRole("row", { name: /DEV-1012/ }).getByRole("link").first().click();
  await page.getByRole("tab", { name: "Thiết bị" }).click();
  const toggle = page.getByRole("switch", { name: "Cho phép gỡ phần mềm" });
  const pill = page.getByText("Đang cho phép gỡ", { exact: true });
  await expect(toggle).not.toBeChecked();
  await expect(page.getByText("Đang chặn gỡ.")).toBeVisible();
  await expect(pill).toHaveCount(0);
  await axe(page, "đang chặn gỡ");

  const dialog = page.getByRole("dialog");
  await toggle.click();
  await axe(page, "hộp thoại cho phép gỡ");
  await dialog.getByRole("button", { name: "Hủy" }).click();
  await expect(toggle).not.toBeChecked();
  await toggle.click();
  await dialog.getByRole("button", { name: "Cho phép gỡ" }).click();
  await expect(toggle).toBeChecked();
  await expect(page.getByText(/^Gỡ được ngay, tới .*DLP Agent/)).toBeVisible();
  await expect(pill).toBeVisible();
  await axe(page, "đang cho phép gỡ");
  await page.reload();
  await expect(toggle).toBeChecked();

  // Tắt bằng bàn phím, không hỏi lại, tiêu điểm ở nguyên trên nút.
  await toggle.focus();
  await page.keyboard.press("Space");
  await expect(toggle).not.toBeChecked();
  await expect(toggle).toBeFocused();
  await expect(page.getByText("Đang chặn gỡ.")).toBeVisible();
  await expect(pill).toHaveCount(0);
  await page.goto("/admin-log");
  await expect(page.getByRole("row", { name: /Tắt cho phép gỡ/ }).first()).toContainText("DEV-1012");
  await expect(page.getByRole("row", { name: /Bật cho phép gỡ/ }).first()).toContainText("DEV-1012");
});

test("máy đã gỡ phần mềm hiện rõ là đã gỡ, không báo mất tín hiệu", async () => {
  await page.goto("/");
  await expect(page.getByRole("listitem").filter({ hasText: "Phần mềm đã bị gỡ" })).toContainText(/máy không còn được giám sát/);
  await page.goto("/devices?q=DEV-0171");
  await expect(page.getByRole("row", { name: /DEV-0171/ })).toContainText("Đã gỡ phần mềm");
  await page.getByRole("row", { name: /DEV-0171/ }).getByRole("link").first().click();
  await page.getByRole("tab", { name: "Thiết bị" }).click();
  await expect(page.getByText(/^Phần mềm đã được gỡ khoảng/)).toBeVisible();
  await axe(page, "máy đã gỡ");
});

test("trang mới không tràn ngang trên điện thoại", async () => {
  await page.setViewportSize({ width: 390, height: 844 });
  for (const path of ["/", "/enroll", "/enroll?tab=all", "/enroll?tab=codes", "/access", "/devices"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.waitForTimeout(300);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), path).toBeLessThanOrEqual(0);
  }
});
