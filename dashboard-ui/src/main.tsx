import "./index.css";

import { QueryClientProvider } from "@tanstack/react-query";
import { createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { StrictMode, useEffect } from "react";
import { createRoot } from "react-dom/client";

import { Layout } from "./layout";
import { queryClient, REAUTH } from "./lib/api";
import { Access } from "./pages/access";
import { AdminLog } from "./pages/adminlog";
import { Audit } from "./pages/audit";
import { DevicePage } from "./pages/device";
import { Devices } from "./pages/devices";
import { Enroll } from "./pages/enroll";
import { IncidentPage, Incidents } from "./pages/incidents";
import { Overview } from "./pages/overview";
import { PolicyPage } from "./pages/policy";
import { useTitle } from "./ui";

function Reauthenticated() {
  useEffect(() => {
    new BroadcastChannel(REAUTH).postMessage("done");
    window.close();
  }, []);
  return <p className="p-6">Đã xác thực. Bạn có thể đóng cửa sổ này.</p>;
}

/** Đăng xuất xong dừng ở đây: chuyển thẳng tới IdP thì phiên IdP còn sống sẽ đăng nhập lại ngay. */
function SignedOut() {
  useTitle("Đã đăng xuất");
  return (
    <main className="grid h-full place-content-center justify-items-center gap-4 p-6 text-center">
      <img src="/icon.svg" alt="" className="size-12" />
      <h1 className="text-2xl font-semibold">Bạn đã đăng xuất</h1>
      <p className="max-w-sm text-dim">Trên máy dùng chung, nhớ đăng xuất cả tài khoản công ty trong trình duyệt.</p>
      <a href="/auth/login" className="inline-flex h-10 items-center rounded-md bg-accent-fill px-5 font-semibold text-white no-underline! hover:brightness-110">Đăng nhập lại</a>
    </main>
  );
}

const root = createRootRoute({ notFoundComponent: () => <p className="p-6">Không có trang này.</p> });
const popup = createRoute({ getParentRoute: () => root, path: "/reauthenticated", component: Reauthenticated });
const signedOut = createRoute({ getParentRoute: () => root, path: "/signed-out", component: SignedOut });
const shell = createRoute({ getParentRoute: () => root, id: "shell", component: Layout });

type Params<K extends string> = Partial<Record<K, string>>;
/** Chỉ giữ tham số đã biết và khác rỗng, để URL gọn khi gửi cho đồng nghiệp. */
const params = <K extends string>(...keys: K[]) => (raw: Record<string, unknown>) =>
  Object.fromEntries(keys.filter((k) => raw[k] !== undefined && raw[k] !== "").map((k) => [k, String(raw[k])])) as Params<K>;

const routes = root.addChildren([
  popup,
  signedOut,
  shell.addChildren([
    createRoute({ getParentRoute: () => shell, path: "/", component: Overview }),
    createRoute({ getParentRoute: () => shell, path: "/devices", component: Devices, validateSearch: params("q", "status", "dept", "risk", "version", "sort", "view") }),
    createRoute({ getParentRoute: () => shell, path: "/devices/$id", component: DevicePage, validateSearch: params("tab", "group") }),
    createRoute({ getParentRoute: () => shell, path: "/incidents", component: Incidents, validateSearch: params("status") }),
    createRoute({ getParentRoute: () => shell, path: "/incidents/$id", component: IncidentPage }),
    createRoute({ getParentRoute: () => shell, path: "/audit", component: Audit, validateSearch: params("q", "range", "from", "to", "stream", "category", "severity", "device", "user", "event") }),
    createRoute({ getParentRoute: () => shell, path: "/admin-log", component: AdminLog }),
    createRoute({ getParentRoute: () => shell, path: "/enroll", component: Enroll, validateSearch: params("tab", "q", "dept") }),
    createRoute({ getParentRoute: () => shell, path: "/access", component: Access }),
    createRoute({ getParentRoute: () => shell, path: "/policy", component: PolicyPage, validateSearch: params("tab") }),
  ]),
]);

const router = createRouter({
  routeTree: routes,
  // Giữ tham số dạng chuỗi thường thay cho JSON để link đọc được.
  parseSearch: (s) => Object.fromEntries(new URLSearchParams(s)),
  stringifySearch: (o) => {
    const s = new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== "") as [string, string][]).toString();
    return s ? "?" + s : "";
  },
});
declare module "@tanstack/react-router" {
  interface Register { router: typeof router }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}><RouterProvider router={router} /></QueryClientProvider>
  </StrictMode>,
);
