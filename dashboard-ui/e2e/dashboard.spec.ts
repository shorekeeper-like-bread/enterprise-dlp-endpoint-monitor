import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { demo, login, type Role } from "./helpers";

let page: Page;
test.beforeAll(async ({ browser }) => { page = await login(browser, "responder"); });
test.afterAll(() => page.close());
test.afterEach(() => page.unrouteAll());

test("tiêu đề cửa sổ chứa HTML hiện dạng chữ", async () => {
  let ran = false;
  page.once("dialog", (d) => { ran = true; d.dismiss(); });
  await page.goto(`/devices/${demo().xss.id}`);
  await expect(page.getByText("<img src=x onerror=alert(1)>", { exact: true })).toBeVisible();
  expect(await page.locator("img[src=x]").count()).toBe(0);
  expect(ran).toBe(false);
});

test("bảng 1.000 máy: chỉ vẽ dòng đang thấy, cuộn không giật", async () => {
  await page.goto("/devices");
  await expect(page.getByText("1.000 / 1.000 máy")).toBeVisible();
  const rows = page.getByRole("table", { name: "Thiết bị" }).locator("tbody tr");
  expect(await rows.count()).toBeLessThan(70);
  const frames = await page.evaluate(async () => {
    const box = document.querySelector("table")!.parentElement!;
    const gaps: number[] = [];
    let last = performance.now();
    for (let i = 0; i < 180; i++) {
      box.scrollTop += 200;
      await new Promise(requestAnimationFrame);
      const now = performance.now();
      gaps.push(now - last);
      last = now;
    }
    return { p95: gaps.sort((a, b) => a - b)[Math.floor(gaps.length * 0.95)]!, end: box.scrollTop };
  });
  console.log(`cuộn 1.000 dòng: khung hình p95 ${frames.p95.toFixed(1)} ms`);
  expect(frames.end).toBeGreaterThan(30_000);
  expect(frames.p95).toBeLessThan(50);
});

test("bộ lọc nằm trên URL, gõ không dấu vẫn tìm được, rỗng thì có nút xóa lọc", async () => {
  await page.goto("/devices");
  await page.getByRole("searchbox", { name: "Tìm trong danh sách" }).fill("nguyen thi an");
  await expect(page).toHaveURL(/q=nguyen/);
  await expect(page.getByRole("link", { name: "DEV-0142" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("link", { name: "DEV-0142" })).toBeVisible();
  await page.getByRole("searchbox", { name: "Tìm trong danh sách" }).fill("không có máy này");
  await expect(page.getByText("Không có máy nào khớp.")).toBeVisible();
  await page.getByRole("cell").getByRole("button", { name: "Xóa bộ lọc" }).click();
  await expect(page.getByText("1.000 / 1.000 máy")).toBeVisible();
  await page.getByRole("link", { name: /^Mất tín hiệu bất thường/ }).click();
  await expect(page.getByRole("link", { name: "DEV-0156" })).toBeVisible();
});

test("lỗi máy chủ hiện nút thử lại", async () => {
  let broken = true;
  await page.route("**/api/v1/audit-events?*", (r) => (broken ? r.fulfill({ status: 500, json: { error: { code: "internal", message: "Lỗi máy chủ." } } }) : r.continue()));
  await page.goto("/audit");
  await expect(page.getByRole("alert")).toContainText("Lỗi máy chủ.");
  broken = false;
  await page.getByRole("button", { name: "Thử lại" }).click();
  await expect(page.getByRole("table", { name: "Nhật ký" }).getByRole("row").nth(3)).toBeVisible();
});

test("mất WebSocket hiện dải vàng, nối lại thì hết", async ({ browser }) => {
  const p = await login(browser, "analyst");
  let up = true;
  const open: { close: () => unknown }[] = [];
  await p.routeWebSocket("**/ws/v1", (ws) => {
    if (!up) return void ws.close();
    ws.connectToServer();
    open.push(ws);
  });
  await p.goto("/devices");
  await expect.poll(() => open.length).toBeGreaterThan(0);
  up = false;
  for (const ws of open) await ws.close();
  await expect(p.getByText(/^Dữ liệu dừng lúc \d\d:\d\d:\d\d, đang kết nối lại$/)).toBeVisible();
  up = true;
  await expect(p.getByText(/^Dữ liệu dừng lúc/)).toHaveCount(0, { timeout: 25_000 });
  await p.close();
});

test("đổi cửa sổ trên máy giả lập tới UI p95 dưới 1,5 giây", async () => {
  test.setTimeout(120_000);
  await page.goto(`/devices/${demo().ok.id}`);
  const label = page.getByRole("region", { name: "Ứng dụng đang dùng" }).locator("p").first();
  await expect(label).not.toHaveText(/Đang chờ/);
  const delays: number[] = await page.evaluate(async () => {
    const box = document.querySelector("section[aria-label='Ứng dụng đang dùng']")!;
    const read = () => box.querySelector("p")?.textContent;
    const out: number[] = [];
    let last = read();
    await new Promise<void>((done) => {
      new MutationObserver((_, o) => {
        if (read() === last) return;
        last = read();
        // Giờ đổi cửa sổ do dlp-demo đóng dấu, cùng đồng hồ với trình duyệt này.
        out.push(Date.now() - Number((box as HTMLElement).dataset.since));
        if (out.length === 12) { o.disconnect(); done(); }
      }).observe(box, { subtree: true, childList: true, characterData: true, attributes: true });
    });
    return out;
  });
  delays.sort((a, b) => a - b);
  console.log("độ trễ live (ms):", delays.join(" "));
  expect(delays[Math.ceil(delays.length * 0.95) - 1]).toBeLessThan(1500);
});

test("nhật ký: lọc, chuỗi hash, xuất CSV", async () => {
  await page.goto("/audit");
  await page.getByRole("button", { name: "USB", exact: true }).click();
  await page.getByRole("searchbox", { name: "Tìm trong nội dung" }).fill("anh-cuoi-nam");
  await page.getByRole("button", { name: "Tìm", exact: true }).click();
  await page.getByRole("button", { name: "Ghi file ra USB" }).click();
  const panel = page.getByRole("complementary", { name: "Chi tiết sự kiện" });
  await expect(panel.getByText("Chuỗi hash hợp lệ")).toBeVisible();
  await expect(panel.getByText("R-USB-01 v2")).toBeVisible();
  await expect(panel.getByText("67,5 điểm")).toBeVisible();
  await expect(page).toHaveURL(/category=USB/);
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "Xuất CSV" }).click();
  expect((await file).suggestedFilename()).toMatch(/\.csv$/);
});

test("log lịch sử của máy có sự cố: mọi dòng đều có chuỗi hash hợp lệ", async () => {
  const result = await page.evaluate(async () => {
    const get = async (path: string) => (await fetch("/api/v1" + path)).json();
    const device = (await get("/devices")).items.find((d: { hostname: string }) => d.hostname === "DEV-0142");
    const from = new Date(Date.now() - 864e5).toISOString();
    const rows = (await get(`/audit-events?device_id=${device.id}&from=${from}`)).items as { event_id: string; seq: number }[];
    const checked = await Promise.all(rows.map(async (e) => ({ seq: e.seq, valid: (await get(`/audit-events/${e.event_id}/verify`)).valid })));
    return { total: rows.length, bad: checked.filter((c) => !c.valid).map((c) => c.seq) };
  });
  expect(result.total).toBeGreaterThan(20);
  expect(result.bad).toEqual([]);
});

test("nhật ký web đòi lý do trước khi tải dữ liệu", async () => {
  const calls: string[] = [];
  page.on("request", (r) => r.url().includes("web-visits") && calls.push(r.headers()["x-access-reason"] ?? ""));
  await page.goto(`/devices/${demo().ok.id}?tab=web`);
  await expect(page.getByRole("heading", { name: "Vì sao cần xem nhật ký web?" })).toBeVisible();
  expect(calls).toHaveLength(0);
  await page.getByLabel("Lý do", { exact: true }).fill("Điều tra sự cố chép mã nguồn");
  await page.getByRole("button", { name: "Mở nhật ký web" }).click();
  await expect(page.getByRole("list", { name: "Thời gian xem theo loại trang" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Nhật ký web" }).getByText("Không ghi tên trang").first()).toBeVisible();
  expect(decodeURIComponent(calls[0]!)).toBe("Điều tra sự cố chép mã nguồn");
});

test("sự cố: dòng thời gian, ghi chú, gói bằng chứng, báo động giả", async () => {
  await page.goto("/incidents");
  await page.getByRole("link", { name: "Ghi mã nguồn ra thiết bị USB" }).click();
  await expect(page.getByRole("table", { name: "Dòng thời gian sự cố" }).getByText(/anh-cuoi-nam\.7z · 387 file mã nguồn/)).toBeVisible();
  await page.getByLabel("Ghi chú mới").fill("Đã gọi quản lý trực tiếp");
  await page.getByRole("button", { name: "Thêm ghi chú" }).click();
  await expect(page.getByRole("article").getByText("Đã gọi quản lý trực tiếp")).toBeVisible();
  const file = page.waitForEvent("download");
  await page.getByRole("button", { name: "Xuất gói bằng chứng" }).click();
  expect((await file).suggestedFilename()).toMatch(/\.zip$/);
  await page.getByRole("button", { name: "Báo động giả" }).click();
  await page.getByLabel("Kết luận").fill("Chép tài liệu đã được duyệt");
  await page.getByRole("button", { name: "Lưu" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0); // hộp thoại và nút mở nó cùng tên với trạng thái
  await expect(page.getByText("Báo động giả", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Mở lại" }).click();
  await expect(page.getByText("Đang điều tra", { exact: true })).toBeVisible();
});

test("Ctrl K tìm máy và mở bằng bàn phím", async () => {
  await page.goto("/");
  await expect(page.getByText("999").or(page.getByRole("link", { name: /^Online/ })).first()).toBeVisible();
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: /Tên máy/ }).fill("0087");
  await expect(page.getByRole("option")).toHaveCount(2); // máy tên DEV-0087 và máy của tài khoản nv0087
  await expect(page.getByRole("option").first()).toContainText("DEV-0087");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: /DEV-0087/ })).toBeVisible();
});

test("màn hình điện thoại: menu mở được, đi trang khác thì đóng, không tràn ngang", async () => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto("/");
  await page.getByRole("button", { name: "Mở menu" }).click();
  const menu = page.getByRole("dialog", { name: "Menu" });
  await expect(menu.getByRole("link", { name: "Tổng quan" })).toHaveAttribute("aria-current", "page");
  await page.keyboard.press("Escape");
  await expect(menu).toHaveCount(0);
  for (const name of ["Thiết bị", "Sự cố", "Nhật ký", "Tổng quan"]) {
    await page.getByRole("button", { name: "Mở menu" }).click();
    await menu.getByRole("link", { name }).click();
    await expect(menu).toHaveCount(0);
    await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
    // Bảng rộng tự cuộn trong khung của nó, phần còn lại phải vừa bề ngang.
    expect(await page.evaluate(() => {
      const box = document.querySelector("main > div:last-child")!;
      return Math.max(box.scrollWidth - box.clientWidth, document.documentElement.scrollWidth - innerWidth);
    }), name).toBeLessThanOrEqual(0);
  }
  await page.setViewportSize({ width: 1440, height: 900 });
});

test("trang tổng quan dẫn tới máy cần xử lý và phòng ban", async () => {
  await page.goto("/");
  await page.getByRole("region", { name: "Theo phòng ban" }).getByRole("link", { name: "Backend" }).click();
  await expect(page.getByRole("group", { name: "Phòng ban" }).getByRole("button", { name: /^Backend/ })).toHaveAttribute("aria-pressed", "true");
  await page.goto("/");
  await page.getByRole("region", { name: "Cần xử lý" }).getByRole("link", { name: /DEV-0142/ }).click();
  await expect(page.getByRole("heading", { name: /DEV-0142/ })).toBeVisible();
});

test("đổi giao diện sáng tối và đăng xuất từ menu tài khoản", async ({ browser }) => {
  const p = await login(browser, "viewer");
  await p.getByRole("button", { name: /Vũ Minh Khoa/ }).click();
  await p.getByText("Tối", { exact: true }).click();
  await p.reload();
  await expect(p.locator("html")).toHaveAttribute("data-theme", "dark");
  await p.getByRole("button", { name: /Vũ Minh Khoa/ }).click();
  await p.getByRole("button", { name: "Đăng xuất" }).click();
  await expect(p.getByRole("heading", { name: "Bạn đã đăng xuất" })).toBeVisible();
  expect((await p.request.get("/api/v1/me")).status()).toBe(401);
  await p.getByRole("link", { name: "Đăng nhập lại" }).click();
  await expect(p.getByRole("link", { name: /Lê Quốc Bảo/ })).toBeVisible();
  expect((await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze()).violations.map((v) => v.id)).toEqual([]);
  await p.close();
});

test("mỗi vai trò chỉ thấy mục của mình", async ({ browser }) => {
  const menus: Partial<Record<Role, string[]>> = {
    viewer: ["Tổng quan", "Thiết bị"], analyst: ["Tổng quan", "Thiết bị", "Sự cố", "Nhật ký", "Luật và policy"], auditor: ["Tổng quan", "Thiết bị", "Sự cố", "Nhật ký", "Luật và policy", "Nhật ký quản trị"], policy_admin: ["Tổng quan", "Thiết bị", "Luật và policy", "Máy và nhân viên"],
  };
  for (const [role, menu] of Object.entries(menus)) {
    const p = await login(browser, role as Role, `/devices/${demo().ok.id}`);
    await expect(p.getByRole("navigation", { name: "Chính" }).getByRole("link")).toHaveText(menu);
    await expect(p.getByRole("heading", { name: /DEV-0142/ })).toBeVisible();
    await expect(p.getByRole("button", { name: "Khóa máy", exact: true })).toHaveCount(0);
    await expect(p.getByRole("tab", { name: "Nhật ký web" })).toHaveCount(role === "analyst" ? 1 : 0);
    await p.close();
  }
});

test("máy mới: tạo mã cài, máy tự hiện kèm hãng và tài khoản, xác nhận là xong", async ({ browser }) => {
  const p = await login(browser, "policy_admin", "/enroll");
  await p.getByRole("button", { name: "Tạo mã cài" }).click();
  const dialog = p.getByRole("dialog");
  await dialog.getByLabel("Phòng ban").fill("Kiểm thử");
  await dialog.getByRole("button", { name: "Tạo mã", exact: true }).click();
  await expect(dialog.getByLabel("Lệnh cài", { exact: true })).toHaveText(/^msiexec \/i dlp-agent\.msi \/qn SERVER_ADDR=\S+ SERVER_NAME=\S+ CA_PINS="[0-9a-f]{64},[0-9a-f]{64}" RELEASE_KEY=[0-9a-f]{64} ENROLL_TOKEN=\S{20,}$/);
  await dialog.getByRole("button", { name: "Xong" }).click();
  const row = p.getByRole("row", { name: /DEV-0225/ });
  await expect(row).toContainText("MSI Modern 14");
  await expect(p.getByLabel("Tên nhân viên dùng DEV-0225")).not.toBeEmpty();
  await p.getByRole("button", { name: "Xác nhận 1 máy" }).click();
  await expect(p.getByRole("tab", { name: "Đang giám sát" })).toHaveAttribute("aria-selected", "true");
  await p.getByRole("tab", { name: "Mới cài" }).click();
  await expect(p.getByText("Không có máy nào đang chờ")).toBeVisible();
  await p.close();
});

test("nhật ký quản trị ghi đủ việc xem live, xem web, tìm và xuất", async ({ browser }) => {
  const p = await login(browser, "auditor", "/admin-log");
  const table = p.getByRole("table", { name: "Nhật ký quản trị" });
  await expect(table.getByRole("row").nth(5)).toBeVisible();
  const seen = await p.evaluate(async () => {
    const all = new Set<string>();
    for (let cursor = "", i = 0; i < 30; i++) {
      const r = await (await fetch("/api/v1/admin-actions" + (cursor && "?cursor=" + cursor))).json();
      r.items.forEach((a: { action: string }) => all.add(a.action));
      if (!(cursor = r.next_cursor)) break;
    }
    return [...all];
  });
  expect(seen).toEqual(expect.arrayContaining(["device.view_live", "device.view_web", "audit.search", "audit.export", "audit.view", "audit.verify", "incident.export"]));
  await p.close();
});

for (const scheme of ["light", "dark"] as const) {
  test(`không có lỗi WCAG AA, giao diện ${scheme}`, async () => {
    test.setTimeout(90_000);
    await page.emulateMedia({ colorScheme: scheme });
    for (const path of ["/", "/devices", "/devices?view=cards", `/devices/${demo().ok.id}`, `/devices/${demo().ok.id}?tab=system`, `/devices/${demo().ok.id}?tab=lock`, `/devices/${demo().ok.id}?tab=web`, "/incidents", "/audit", "/policy", "/signed-out"]) {
      await page.goto(path);
      await page.waitForLoadState("networkidle").catch(() => {});
      const { violations } = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
      expect(violations.map((v) => `${path}: ${v.id} ${v.nodes.slice(0, 2).map((n) => n.html.slice(0, 160)).join(" | ")}`)).toEqual([]);
    }
  });
}
