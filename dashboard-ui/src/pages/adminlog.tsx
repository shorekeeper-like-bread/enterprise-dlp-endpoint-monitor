import { useInfiniteQuery, useQuery } from "@tanstack/react-query";

import { api, must } from "../lib/api";
import { useFleet, useNames } from "../lib/fleet";
import { dateTime } from "../lib/time";
import { type Column, Page, Table } from "../ui";

const names: Record<string, string> = {
  "session.login": "Đăng nhập", "session.logout": "Đăng xuất", "device.view": "Xem thông tin máy", "device.view_live": "Xem trực tiếp", "device.view_web": "Xem nhật ký web", "device.view_system_changes": "Xem thay đổi hệ thống",
  "device.approve": "Xác nhận máy", "device.revoke": "Thu hồi máy", "device.retire": "Cho máy nghỉ", "device.recovery_code": "Cấp mã mở khóa", "device.soft_lock": "Khóa mềm máy", "device.hard_isolate": "Cô lập mạng máy", "device.unlock": "Mở khóa máy", "device.allow_uninstall": "Bật cho phép gỡ", "device.forbid_uninstall": "Tắt cho phép gỡ", "device.uninstall_token": "Cấp lệnh gỡ dùng một máy", "audit.search": "Tìm nhật ký", "audit.view": "Xem một sự kiện", "audit.verify": "Kiểm chuỗi hash",
  "audit.export": "Xuất nhật ký", "admin_actions.view": "Xem nhật ký quản trị", "incident.view": "Xem sự cố", "incident.timeline": "Xem dòng thời gian sự cố", "incident.update": "Cập nhật sự cố", "incident.note": "Ghi chú sự cố", "incident.export": "Xuất gói bằng chứng",
  "lock.approve_bulk": "Duyệt khóa hàng loạt", "lock_command.cancel": "Hủy lệnh khóa", "employee.create": "Thêm nhân viên", "employee.notice_ack": "Ghi nhận thông báo giám sát", "enrollment_token.create": "Tạo mã cài",
  "rule.save": "Sửa luật", "policy.publish": "Phát hành policy", "policy.rollout": "Đổi tỷ lệ phát hành", "policy.breaker": "Tự ngắt luật khóa nhầm", "fleet_alert.ack": "Nhận xử lý báo động",
  "release.publish": "Đưa bản cài lên server", "release.rollout": "Đổi tỷ lệ bản cài", "admin.create": "Thêm quản trị viên", "device.assign": "Gán nhân viên cho máy", "device.rename": "Đổi tên máy", "enrollment_token.revoke": "Hủy mã cài", "console_machine.activate": "Kích hoạt máy mở web",
  "access.account_add": "Thêm người xem", "access.account_update": "Sửa người xem", "access.machine_add": "Cấp mã mở web", "access.machine_revoke": "Thu hồi máy mở web", "keys.rotate": "Tạo khóa mới", "keys.retire": "Bỏ khóa cũ", "database.restore": "Khôi phục database", "audit.purge": "Dọn nhật ký hết hạn",
};

const SYSTEM = "00000000-0000-0000-0000-000000000001";

export function AdminLog() {
  const fleet = useFleet().data;
  const machine = useNames();
  const admins = useQuery({ queryKey: ["admins"], queryFn: () => must(api.GET("/admins")) }).data?.items;
  const q = useInfiniteQuery({
    queryKey: ["admin-actions"], initialPageParam: "", staleTime: 0,
    queryFn: ({ pageParam: cursor }) => must(api.GET("/admin-actions", { params: { query: cursor ? { cursor } : {} } })),
    getNextPageParam: (p) => p.next_cursor || undefined,
  });
  const rows = q.data?.pages.flatMap((p) => p.items);
  type Row = NonNullable<typeof rows>[number];
  const columns: Column<Row>[] = [
    { key: "id", head: "Số", width: "5rem", cell: (a) => a.id },
    { key: "at", head: "Lúc", width: "11rem", cell: (a) => <time className="tabular-nums">{dateTime(a.occurred_at)}</time> },
    { key: "who", head: "Người thao tác", width: "14rem", cell: (a) => admins?.find((x) => x.id === a.actor_id)?.display_name ?? (a.actor_id === SYSTEM ? "Hệ thống" : a.actor_id) },
    { key: "act", head: "Thao tác", width: "14rem", cell: (a) => names[a.action] ?? a.action },
    { key: "to", head: "Đối tượng", width: "14rem", cell: (a) => (a.target_type === "device" && machine(a.target_id, fleet?.find((d) => d.id === a.target_id)?.hostname)) || a.target_id },
    { key: "why", head: "Lý do", cell: (a) => <span title={a.reason ?? ""}>{a.reason ?? "—"}</span> },
    { key: "ip", head: "IP", width: "8rem", cell: (a) => a.source_ip },
  ];
  return (
    <Page title="Nhật ký quản trị" note="Ai đã xem gì và thay đổi gì trên hệ thống này.">
      <Table label="Nhật ký quản trị" rows={rows} columns={columns} id={(a) => String(a.id)} error={rows ? undefined : q.error} retry={() => q.refetch()} more={{ has: q.hasNextPage, busy: q.isFetchingNextPage, load: q.fetchNextPage }} empty="Chưa có thao tác nào." />
    </Page>
  );
}
