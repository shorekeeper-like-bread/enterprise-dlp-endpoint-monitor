import type { AuditEvent, Device, Me, Role, Rule } from "./api";
import { dateTime } from "./time";

export const roles: Record<Role, string> = {
  owner: "Chủ hệ thống", viewer: "Chỉ xem máy", analyst: "Xem và điều tra", responder: "Điều tra và khóa máy", policy_admin: "Quản trị chính sách", auditor: "Kiểm toán",
};

/** `departments` khác null nghĩa là người này chỉ được chủ cho xem vài phòng ban. */
type Who = Pick<Me, "role"> & Partial<Pick<Me, "departments">>;
const has = (...allowed: Role[]) => (w: Who) => w.role === "owner" || allowed.includes(w.role);
const whole = (check: (w: Who) => boolean) => (w: Who) => check(w) && !w.departments;
export const can = {
  investigate: has("analyst", "responder", "auditor"),
  web: has("analyst", "responder"),
  editIncident: has("analyst", "responder"),
  lock: has("responder"),
  policy: has("policy_admin"),
  readPolicy: whole(has("analyst", "responder", "policy_admin", "auditor")),
  ackAlert: whole(has("responder", "policy_admin")),
  audit: has("auditor"),
  own: has(),
};

export const modes: Record<Rule["mode"], { label: string; text: string; tone: Tone; icon: string }> = {
  off: { label: "Tắt", text: "Máy trạm bỏ qua luật này.", tone: "dim", icon: "ban" },
  observe: { label: "Theo dõi", text: "Chấm điểm và cảnh báo, không bao giờ khóa máy.", tone: "accent", icon: "info" },
  enforce: { label: "Khóa máy", text: "Được góp vào quyết định tự khóa máy.", tone: "serious", icon: "lock" },
};

export const severities = ["Thông tin", "Cảnh báo", "Cao", "Nghiêm trọng"] as const;
export const severityTone = ["dim", "warning", "serious", "critical"] as const;
export type Tone = "dim" | "good" | "warning" | "serious" | "critical" | "accent";
export const riskTone = (score: number): Tone => (score >= 85 ? "critical" : score >= 60 ? "serious" : score >= 30 ? "warning" : "dim");

export const categories: Record<string, string> = {
  GIT: "Git", FILE: "File", USB: "USB", WEB_UPLOAD: "Tải lên web", NETWORK: "Mạng", CLIPBOARD: "Clipboard", PROCESS: "Tiến trình",
  SYSTEM_CHANGE: "Thay đổi hệ thống", LOCK_ACTION: "Khóa máy", AGENT: "Agent",
};

export const groups: Record<string, string> = {
  software: "Phần mềm", service: "Dịch vụ, driver", autorun: "Tự khởi động", scheduled_task: "Tác vụ định kỳ", account: "Tài khoản",
  defender: "Defender", firewall: "Tường lửa", network: "Mạng", certificate: "Chứng chỉ", os: "Hệ điều hành",
};

const siteCategories: Record<string, string> = {
  banking: "Ngân hàng, thanh toán", health: "Y tế", religion: "Tôn giáo", union: "Công đoàn", recruitment: "Tuyển dụng", social: "Mạng xã hội", personal_email: "Email cá nhân", news: "Tin tức",
  cloud_personal: "Lưu trữ đám mây cá nhân", chat_external: "Chat bên ngoài", paste_site: "Trang chia sẻ văn bản", ai_public: "AI công cộng", file_sharing: "Gửi file", code_hosting: "Kho mã nguồn",
  dev_reference: "Tài liệu lập trình", uncategorized: "Chưa phân loại",
};
export const site = (c: unknown) => siteCategories[String(c)] ?? String(c ?? "Chưa rõ");

const events: Record<string, string> = {
  "git.push": "Đẩy mã nguồn", "git.remote_changed": "Đổi remote git", "git.export": "Xuất kho git",
  "file.archive_created": "Tạo file nén", "file.archive_renamed": "Đổi tên file nén", "file.bulk_copy": "Chép hàng loạt", "file.git_dir_copied": "Chép thư mục .git",
  "file.secret_outside_workspace": "Chép file bí mật", "usb.connected": "Cắm USB", "usb.disconnected": "Rút USB", "usb.file_written": "Ghi file ra USB",
  "web.upload": "Tải file lên web", "web.visit": "Truy cập web", "network.app_upload": "Ứng dụng gửi dữ liệu", "network.file_transfer": "Truyền file",
  "clipboard.copied": "Sao chép", "clipboard.pasted_to_web": "Dán lên web", "process.foreground": "Chuyển cửa sổ", "process.remote_tool": "Mở phần mềm điều khiển từ xa",
  "process.unmanaged_browser": "Mở trình duyệt ngoài quản lý", "system.power": "Bật tắt máy", "system.session": "Phiên đăng nhập", "system.software_changed": "Phần mềm thay đổi",
  "system.service_changed": "Dịch vụ thay đổi", "system.autorun_changed": "Tự khởi động thay đổi", "system.task_changed": "Tác vụ định kỳ thay đổi",
  "system.account_changed": "Tài khoản thay đổi", "system.defender_config_changed": "Defender thay đổi", "system.firewall_changed": "Tường lửa thay đổi",
  "system.network_changed": "Mạng thay đổi", "system.certificate_changed": "Chứng chỉ thay đổi", "system.os_changed": "Hệ điều hành thay đổi",
  "system.time_changed": "Đổi giờ hệ thống", "system.event_log_cleared": "Xóa event log", "system.bitlocker": "BitLocker", "system.update_installed": "Cài bản cập nhật",
  "agent.started": "Agent khởi động", "agent.stopped": "Agent dừng", "agent.uninstalled": "Gỡ agent khỏi máy", "agent.tamper": "Agent bị can thiệp", "agent.source_unavailable": "Nguồn log không mở được",
  "agent.buffer_overflow": "Bộ đệm đầy", "agent.certificate_renewed": "Gia hạn chứng chỉ", "agent.chain_rejected": "Chuỗi hash bị từ chối", "agent.event_log_gap": "Event log bị khuyết",
  "agent.audit_policy_repaired": "Bật lại audit policy", "agent.policy_applied": "Nhận policy mới", "agent.policy_rejected": "Từ chối policy",
  "agent.trust_updated": "Nhận khóa tin cậy mới", "agent.update_started": "Bắt đầu cập nhật agent", "agent.updated": "Cập nhật agent xong", "agent.update_failed": "Cập nhật lỗi, đã quay lại bản cũ", "agent.update_rejected": "Từ chối bản cài sai chữ ký",
  "lock.applied": "Khóa máy", "lock.released": "Mở khóa máy", "lock.auto_locked": "Máy tự khóa", "lock.would_lock": "Đủ điều kiện khóa (chạy thử)", "lock.restored": "Dựng lại khóa sau khởi động",
  "lock.unlocked_offline": "Mở bằng mã khôi phục", "lock.command_rejected": "Từ chối lệnh khóa",
};
export const eventName = (t: string) => events[t] ?? t;

const details: Record<string, string> = {
  process_name: "Chương trình", parent_process: "Chương trình cha", publisher: "Nhà phát hành", path: "Đường dẫn", command_line: "Dòng lệnh", os_user: "Tài khoản Windows",
  repo: "Kho mã", repo_path: "Thư mục kho", repo_class: "Nhóm kho", protected_repo: "Kho được bảo vệ", protected_overlap_pct: "Trùng kho bảo vệ (%)", destination: "Đích",
  destination_host: "Máy đích", destination_path: "Đường dẫn đích", destination_allowed: "Đích được phép", file_name: "Tên file", size_bytes: "Dung lượng", sha256: "SHA-256",
  hash_scope: "Phạm vi băm", detected_type: "Loại thật", extension_mismatch: "Sai phần mở rộng", entry_count: "Số mục", source_file_count: "Số file mã nguồn", secret_file_count: "Số file bí mật",
  volume: "Ổ đĩa", usb: "USB", vendor_id: "Hãng", product_id: "Sản phẩm", serial: "Serial", matched_archive_seq: "Khớp file nén (seq)", matched_archive: "File nén khớp", blocked: "Đã chặn",
  browser: "Trình duyệt", host: "Trang", title: "Tiêu đề", site_category: "Loại trang", active_s: "Thời gian xem", visit_count: "Số lượt", first_at: "Mở lần đầu", file_count: "Số file", files: "File", method: "Cách chọn",
  content_class: "Loại nội dung", line_count: "Số dòng", window_title: "Tiêu đề cửa sổ", title_redacted: "Tiêu đề đã ẩn", group: "Nhóm", object: "Đối tượng", old_value: "Giá trị cũ", new_value: "Giá trị mới",
  detected_by: "Phát hiện qua", actor: "Người thực hiện", source: "Nguồn", remote_ip: "IP đích", remote_port: "Cổng", bytes_sent: "Đã gửi", inferred: "Suy luận", tool: "Công cụ", pid: "PID",
  export_kind: "Kiểu xuất", output: "File xuất", outside_workspace: "Ngoài thư mục làm việc", is_source_file: "Là mã nguồn", is_secret_file: "Là file bí mật", sample_paths: "Ví dụ đường dẫn",
};
export const detailName = (k: string) => details[k] ?? k;

export function bytes(n: number) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  for (; n >= 1024 && i < units.length - 1; i++) n /= 1024;
  return `${n.toLocaleString("vi-VN", { maximumFractionDigits: i ? 1 : 0 })} ${units[i]}`;
}

export function detailValue(k: string, v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "boolean") return v ? "Có" : "Không";
  if (typeof v === "number" && (k === "size_bytes" || k === "bytes_sent")) return bytes(v);
  if (k === "first_at") return dateTime(String(v));
  if (k === "site_category") return site(v);
  if (k === "group") return groups[String(v)] ?? String(v);
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

const confidence: Record<string, string> = { event: "từ event log", inferred: "suy luận", unknown: "không rõ" };
export function actor(e: AuditEvent) {
  const a = e.details.actor as { name?: string; sid?: string; confidence?: string } | undefined;
  return { name: a?.name ?? a?.sid ?? "—", confidence: confidence[a?.confidence ?? "unknown"] ?? "không rõ" };
}

/** Một dòng mô tả ngắn. Mọi giá trị đến từ máy trạm nên chỉ dùng làm text. */
export function summary(e: AuditEvent): string {
  const d = e.details as Record<string, unknown>;
  const s = (k: string) => (d[k] === null || d[k] === undefined ? "" : String(d[k]));
  const join = (...parts: (string | false)[]) => parts.filter(Boolean).join(" · ");
  const away = d.destination_allowed === false && "đích ngoài danh sách";
  if (e.category === "SYSTEM_CHANGE") return join(s("object"), s("old_value") ? `${s("old_value")} → ${s("new_value") || "không còn"}` : s("new_value"));
  switch (e.event_type) {
    case "git.push":
    case "git.remote_changed":
      return join(`${s("repo")} → ${s("destination_host") || s("destination") || "?"}`, away);
    case "usb.file_written":
      return join(`${s("file_name")} → ${s("volume")}`, typeof d.size_bytes === "number" && bytes(d.size_bytes), !!d.matched_archive_seq && "khớp file nén đã theo dõi");
    case "usb.connected":
    case "usb.disconnected":
      return join(s("volume"), `${s("vendor_id")}:${s("product_id")}`, s("serial"));
    case "web.upload":
      return join(`${s("file_count")} file → ${s("destination_host") || site(d.site_category)}`, typeof d.size_bytes === "number" && bytes(d.size_bytes), away);
    case "web.visit":
      return join(s("host") || site(d.site_category), s("title"));
    case "clipboard.copied":
    case "clipboard.pasted_to_web":
      return join(s("content_class") === "source_code" ? "mã nguồn" : s("content_class"), `${s("line_count")} dòng`, s("destination_host") || s("process_name"));
    case "process.foreground":
      return join(s("process_name"), s("window_title"));
    case "file.archive_created":
      return join(s("path"), !!d.source_file_count && `${s("source_file_count")} file mã nguồn`, s("protected_repo"));
  }
  return join(s("process_name"), s("path") || s("destination") || s("file_name") || s("command_line") || s("reason"));
}

export const incidentStatus: Record<string, string> = { open: "Mới", investigating: "Đang điều tra", confirmed: "Xác nhận vi phạm", false_positive: "Báo động giả", closed: "Đã đóng" };
export const lockActions = { SOFT_LOCK: "Khóa mềm", HARD_ISOLATE: "Cô lập", UNLOCK: "Mở khóa" } as const;
const steps: Record<string, string> = {
  verify_signature: "Kiểm chữ ký lệnh", persist_lock_state: "Lưu trạng thái khóa", network_isolation: "Giới hạn mạng", network_release: "Mở lại mạng", lock_desktop: "Khóa màn hình", disconnect_session: "Ngắt phiên",
  deny_logon: "Chặn đăng nhập",
};
export const stepName = (n?: string) => steps[n ?? ""] ?? n ?? "";

const apps: Record<string, string> = { "code.exe": "Visual Studio Code", "chrome.exe": "Google Chrome", "msedge.exe": "Microsoft Edge", "windowsterminal.exe": "Windows Terminal", "slack.exe": "Slack", "explorer.exe": "File Explorer", "idea64.exe": "IntelliJ IDEA", "devenv.exe": "Visual Studio" };
export const appName = (p: string) => apps[p.toLowerCase()] ?? p.replace(/\.exe$/i, "");

export const ONLINE_MS = 45_000;
export const isOnline = (d: Device, now: number) => !!d.last_seen_at && now - Date.parse(d.last_seen_at) < ONLINE_MS;

export type Status = "isolated" | "locked" | "locking" | "alert" | "online" | "lost" | "removed" | "offline" | "pending" | "retired";
export const statuses: Record<Status, { label: string; tone: Tone; icon: string }> = {
  isolated: { label: "Đang cô lập", tone: "critical", icon: "ban" }, locked: { label: "Đang khóa", tone: "serious", icon: "lock" },
  locking: { label: "Chờ khóa", tone: "warning", icon: "clock" }, alert: { label: "Rủi ro cao", tone: "critical", icon: "alert" },
  online: { label: "Online", tone: "good", icon: "dot" }, lost: { label: "Mất tín hiệu", tone: "warning", icon: "alert" }, removed: { label: "Đã gỡ phần mềm", tone: "warning", icon: "x" }, offline: { label: "Offline", tone: "dim", icon: "ring" },
  pending: { label: "Chờ xác nhận", tone: "accent", icon: "clock" }, retired: { label: "Đã thu hồi", tone: "dim", icon: "x" },
};

/** Huy hiệu chính của một dòng; ba chiều đầy đủ nằm ở statusDetail. */
export function status(d: Device, now: number): Status {
  if (d.enroll_state === "pending") return "pending";
  if (d.enroll_state !== "active") return "retired";
  if (d.lock_state === "HARD_ISOLATED") return "isolated";
  if (d.lock_state === "SOFT_LOCKED") return "locked";
  if (d.lock_pending) return "locking";
  if (d.risk_score >= 60) return "alert";
  if (isOnline(d, now)) return "online";
  return d.removed ? "removed" : d.lost ? "lost" : "offline";
}

export const lockStates = { UNLOCKED: "Không khóa", SOFT_LOCKED: "Khóa mềm", HARD_ISOLATED: "Cô lập" } as const;
export const connection = (d: Device, now: number) => (isOnline(d, now) ? "Online" : d.removed ? "Đã gỡ phần mềm" : d.lost ? "Mất tín hiệu bất thường" : "Offline");
export const statusDetail = (d: Device, now: number) =>
  `Kết nối: ${connection(d, now)}\nKhóa: ${lockStates[d.lock_state]}${d.lock_pending ? " (đang chờ máy xác nhận lệnh khóa)" : ""}\nRủi ro: ${d.risk_score}/100`;

/** Tên chủ đặt cho máy, chưa đặt thì là tên trong Windows. */
export const nameOf = (d: Pick<Device, "label" | "hostname">) => d.label || d.hostname;
/** Kèm tên Windows, cho những chỗ nhầm máy là có hậu quả. */
export const fullName = (d: Pick<Device, "label" | "hostname">) => (d.label ? `${d.label} (${d.hostname})` : d.hostname);
/** Chữ đi sau tên máy: tên đã là tên nhân viên thì không lặp lại. */
export const whose = (d: Device) => (!d.label ? (d.owner_name ?? "Chưa gán nhân viên") : d.label === d.owner_name || !d.owner_name ? d.hostname : `${d.hostname}, ${d.owner_name}`);

const gb = (n: number) => (n >= 1000 ? `${(n / 1000).toLocaleString("vi-VN", { maximumFractionDigits: 1 })} TB` : `${n} GB`);
export const cpuName = (d: Device) => (d.hardware.cpu ?? "").replace(/\((R|TM)\)|\bCPU\b|\bProcessor\b|@.*$|\b(with|w\/) Radeon.*$|\d+-Core\b|^\d+th Gen /gi, "").replace(/\s+/g, " ").trim();
export const memory = (d: Device) => (d.hardware.ram_mb ? `${Math.round(d.hardware.ram_mb / 1024)} GB RAM` : "");
export const storage = (d: Device) => (d.hardware.disks?.length ? d.hardware.disks.map((x) => gb(x.size_gb)).join(" + ") : "");
/** "Intel Core i7-1365U, 16 GB RAM, 512 GB" */
export const specs = (d: Device) => [cpuName(d), memory(d), storage(d)].filter(Boolean).join(", ");

/** Tên pháp nhân nhà sản xuất ghi trong máy, đổi về tên quen gọi. */
const makers: [RegExp, string][] = [[/^dell/i, "Dell"], [/^lenovo/i, "Lenovo"], [/^(hp|hewlett)/i, "HP"], [/^asus/i, "ASUS"], [/^micro-?star/i, "MSI"], [/^acer/i, "Acer"], [/^gigabyte/i, "Gigabyte"], [/^microsoft/i, "Microsoft"]];
export function machineName(d: Pick<Device, "manufacturer" | "model">) {
  const maker = makers.find(([p]) => p.test(d.manufacturer))?.[1] ?? d.manufacturer;
  return (d.model.toLowerCase().startsWith(maker.toLowerCase()) ? d.model : `${maker} ${d.model}`.trim()) || "Chưa rõ loại máy";
}

/** Bỏ dấu để gõ "nguyen an" vẫn ra "Nguyễn An". */
export const plain = (s: string) => s.normalize("NFD").replace(/\p{M}/gu, "").replace(/đ/g, "d").replace(/Đ/g, "D").toLowerCase();
