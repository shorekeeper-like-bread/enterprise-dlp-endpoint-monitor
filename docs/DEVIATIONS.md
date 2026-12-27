# Khác biệt so với SPEC.md

| Mục | Đặc tả | Đã làm | Lý do |
|---|---|---|---|
| 6.1 `devices.serial_number` | `UNIQUE` | Chỉ duy nhất trong các máy `active` | Máy cài lại Windows phải ghi danh lại được. Trùng serial với máy đã có thì vào danh sách chờ; chủ xác nhận thì bản ghi cũ tự `retired`, nên token không chiếm được máy đang chạy |
| 6.1 `device_certificates` | Chỉ có `spki_sha256` | Thêm `spki_der` | Không có khóa công khai thì không kiểm lại được chữ ký batch cũ |
| 6.1 `enrollment_tokens` | | Thêm `owner_user_id` | Biết nhân viên đã nhận thông báo giám sát (7.8) thì mới cho máy `active` ngay |
| 6.1 `incidents` | | Thêm `rule_ids`, `summary` | Incident do server mở cần nói rõ vì sao |
| 6.1 `lock_commands` | | Thêm `idempotency_key` | Header `Idempotency-Key` ở 3.7 cần chỗ lưu |
| 6.1 | | Thêm bảng `admin_sessions` | Phiên phía server, thu hồi được ngay |
| 6.1 phân vùng | Viết sẵn tháng 01/2027 | Hàm `ensure_audit_partitions(n)`, server gọi lúc khởi động và mỗi ngày | Role của server không có quyền tạo bảng; hàm chỉ cho tạo đúng phân vùng log |
| 6.1 quyền `dlp_app` | `GRANT UPDATE` mọi bảng rồi `REVOKE` | Liệt kê từng bảng được cấp | Bảng mới mặc định không có quyền, tránh quên `REVOKE` |
| 1.2 bước 3 | Chỉ nói `OUT_OF_RANGE` | Thêm `ABORTED` khi agent gửi nội dung khác cho seq đã nhận | Máy khôi phục snapshot sẽ viết lại lịch sử; nếu chỉ khử trùng theo seq thì log mới bị bỏ âm thầm |
| 1.2 | | Event hỏng vẫn được lưu, đánh dấu `details.malformed` | Từ chối thì event đó kẹt mãi đầu spool và chặn mọi log sau nó |
| 2.3 `Command` | | Thêm tin `CommandHello`, `CommandReceived` | `DELIVERED` phải là máy đã nhận thật; trạng thái phải đến trước lệnh tồn đọng (5.5) |
| 5.5 mốc mở offline | | Tính bằng khoảng cách `sent_at − unlocked_offline_at` | Giờ máy có thể sai |
| 3.7 CSRF | CSRF token | Thêm kiểm `Sec-Fetch-Site` | Lớp thứ hai, không tốn gì |
| 0.2 `GIT_HOSTS_ALLOW` | Danh sách host | Host hoặc `host/tổ-chức` | Công ty dùng GitHub/GitLab.com; cho phép cả host thì push lên tài khoản cá nhân cũng lọt |
| 2.2 cây thư mục | | Thêm crate `link` (gRPC, mTLS) và `installer` (MSI) | Test được phần mạng với server thật mà không cần quyền SYSTEM |
| 4.1 IPC | Kiểm chữ ký số của tiến trình đầu kia | Kiểm đường dẫn ảnh nằm trong thư mục cài đặt | Chưa có chứng thư ký mã. Thư mục đó chỉ quản trị viên ghi được |
| 4.1 IPC | ACL chỉ SID của phiên | ACL cho người đăng nhập tại máy (`IU`), chặn đăng nhập mạng | Một pipe phục vụ mọi phiên; phiên nào gửi thì xác định bằng PID |
| 4.2.3 | Heartbeat pipe 2 giây giữa hai service | Canh trạng thái qua SCM mỗi 1 giây | Bắt được kill và crash. Phát hiện treo làm ở Phase 5 |
| 4.3 thiết bị | `RegisterDeviceNotification` | Kiểm danh sách ổ đĩa mỗi 0,5 giây | Cùng kết quả, ít code hơn, không lỡ thông báo |
| 4.3 | Khóa cây tiến trình bằng `(pid, thời điểm tạo)` | Khóa bằng `pid`, xóa khi có event kết thúc | Event đến đúng thứ tự trong cùng phiên ETW |
| 4.7 b | Đối chiếu file upload với `tainted_files` | Chỉ ghi tên và kích thước | Trình duyệt không cho extension biết đường dẫn thật. Đối chiếu theo tên và cỡ làm cùng Rule Engine |
| 5.4 `LockWorkStation` | Gọi qua `dlp-session`, chờ 500 ms | Mở một tiến trình `dlp-session --lock` mới cho mỗi lần khóa, vẫn chờ 500 ms rồi ngắt phiên | Helper đang chạy bị treo cũng không cản được việc khóa |
| 5.5 | Agent giữ `K_rec` để kiểm mã | Trạng thái khóa trên đĩa chỉ chứa dấu kiểm của mã hiện tại; `dlp-lockui`, `dlp-guard`, `dlp-rescue` tự kiểm | Mở được máy khi `agentd` hỏng mà không phải đưa `K_rec` cho tiến trình khác |
| 6.1 `users.kind` | | Thêm loại `system` | Gói khẩn do cầu dao phát hành cần có tác giả |
| 4.2.3 | Heartbeat pipe 2 giây | Nhịp trong registry không lưu đĩa, coi là treo sau 60 giây | Pipe thêm một đường giao tiếp phải bảo vệ. Kill và crash vẫn bắt trong 1 giây qua SCM |
| 5.4, 7.5 | Ô mở khóa ở màn hình đăng nhập và `deny_logon` | Chưa làm | SPEC ghi là tùy chọn; `deny_logon` mà thiếu ô mở khóa thì khóa luôn đường nhập mã. Bước này báo `SKIPPED` |
| 7.5 fuzz | Không nêu công cụ | Bộ đột biến tự viết | `cargo-fuzz` không chạy với bản GNU trên Windows |
| 7.8 | Báo cáo hằng tháng gửi auditor | Auditor tự xem ở Nhật ký quản trị | Chưa có kênh gửi mail; ghi thành việc định kỳ trong `RUNBOOK.md` |
| 6.1 | | Thêm bảng `agent_releases`, `restores`, `audit_gaps`, `trust_bundles` và luật máy chủ `R-OPS-03` | Cập nhật theo vòng, khai báo khôi phục, máy bỗng im lặng |
| 6.1 | | Thêm bảng `fleet_alerts` | Báo động cầu dao phải có người nhận xử lý |
| 3.2 quyền | Năm vai trò ngang hàng | Thêm `owner` duy nhất, có mọi quyền; người khác chỉ xem phòng ban được cho | Yêu cầu của người dùng ngày 24/12/2026. Mất tách bạch giữa người điều tra và người kiểm toán: chủ đọc được nhật ký về chính mình nhưng không sửa được, chuỗi hash và kho WORM vẫn giữ |
| 1.3 token ghi danh | Hạn 24 giờ | Mã cài nhiều máy hạn tới 90 ngày | Cài qua GPO kéo dài nhiều tuần. Máy dùng mã này luôn phải chờ chủ xác nhận |
| 4.7, 7.8 | Máy chưa xác nhận không gửi gì | Gửi tên máy, hãng, đời máy, cấu hình phần cứng, tài khoản và tên người đăng nhập | Để chủ nhận ra máy mà không phải tự nhập. Không có log hoạt động nào trước khi xác nhận |

## Rà an ninh 24/12/2026

- Đặc tả ghi quét phụ thuộc bằng `cargo audit`, `govulncheck`, `npm audit`; thay bằng `scripts/vulns.py` tra OSV cho cả ba. OSV gồm dữ liệu của RustSec, Go và GitHub. Khác `govulncheck` ở chỗ báo cả lỗ hổng trong phần mã không gọi tới, tức là chặt hơn.

## Chưa làm trong Phase 2, có chủ ý

- Token gỡ cài đặt, DACL tiến trình, tự cập nhật: đã làm ở Phase 5. Từ 24/12/2026 chủ bật nút trên trang máy thì server tự gửi token xuống agent, gỡ trong Windows không phải gõ gì. Ký số gói cài: chờ công ty mua chứng thư ký mã.
- `usb_mode = block_write`: thuộc phần chặn, Phase 4.
- Hook `showOpenFilePicker` và `showDirectoryPicker` trong trang: đã làm ngày 25/12/2026 (`browser-extension/src/picker.js`, extension 0.3.0). Thư mục chỉ liệt kê 500 file đầu.

## Chưa làm trong Phase 1, có chủ ý

- Xóa phân vùng hết hạn, neo WORM, xoay CA và khóa ký: đã làm ở Phase 5.
- `docker-compose.dev.yml`: thay bằng `scripts/dev.py`, tự dựng PostgreSQL tạm.
