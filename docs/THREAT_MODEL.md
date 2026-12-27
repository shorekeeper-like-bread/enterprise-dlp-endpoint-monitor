# Mô hình đe dọa

Server từ Phase 1, agent từ Phase 2.

## Server

| Kẻ tấn công | Chặn được | Còn lại |
|---|---|---|
| Nhân viên giả làm máy khác | `device_id` lấy từ chứng chỉ, lệch là từ chối | |
| Người nhặt được token ghi danh | Token 256 bit, 24 giờ, đếm số lần, có thể gắn serial; máy thuộc token nhiều lần phải duyệt | Token một lần gắn nhân viên cho máy active ngay |
| Chiếm cổng mạng hoặc khóa TLS server | Không giả được lệnh khóa: lệnh ký Ed25519 bằng khóa riêng | Đọc được log đang gửi tới |
| Chiếm tiến trình `dlp-server` | Không sửa, xóa được log cũ | **Ký được lệnh khóa và đọc khóa khôi phục gốc**, vì hai khóa nằm trong RAM. Phase 5 chuyển sang KMS/HSM |
| Quản trị viên DB (superuser) | `verify-chain` chỉ ra dòng bị sửa; tính lại hash cả batch vẫn bị chữ ký thiết bị tố cáo | **Xóa đồng bộ cả đuôi log, batch và đầu chuỗi thì chưa phát hiện được** cho tới khi có neo WORM ở Phase 5. Thay payload bằng tombstone giữ nguyên hash cũng qua được kiểm tra, nhưng làm tăng số `tombstones` trong báo cáo |
| Admin lạm quyền | Mọi thao tác ghi cùng transaction vào chuỗi hash riêng; không ghi được thì thao tác thất bại | Cần người có vai trò `auditor` thực sự đọc |
| Người ngoài biết địa chỉ web, kể cả có mật khẩu công ty | Máy chưa được chủ cấp mã chỉ thấy ô nhập mã; mã 60 bit, một lần, 24 giờ | Chép được cookie máy **và** đăng nhập được tài khoản gắn với nó |
| Người được chủ thêm xem quá phòng của mình | Database lọc theo phòng ban ở mức role, không dựa vào từng câu truy vấn | |
| Mã cài bị lộ | Máy lạ chỉ vào danh sách chờ, không gửi được log, chủ từ chối hoặc hủy mã | Kẻ có mã làm đầy danh sách chờ, tối đa bằng số máy của mã |
| Người ngoài dò mã kích hoạt máy | 10 lần sai trong 15 phút thì chặn địa chỉ đó và báo chủ; gửi dồn cùng lúc cũng không lọt thêm. IPv6 gom theo /64 | Cả văn phòng chung một địa chỉ thì một người phá là máy mới ở đó phải đợi 15 phút. Người đã vào web không bị ảnh hưởng |
| Người ngoài dò mã cài | Mã 256 bit; 1.000 lần sai trong 15 phút thì chặn và báo chủ. Server chỉ ký chứng chỉ sau khi mã đúng | |
| Người ngoài gửi dồn dập để làm nghẽn | Kết nối treo bị cắt sau 10 giây; giới hạn header, thân yêu cầu, số luồng mỗi kết nối. Đo ngày 24/12: 81.000 yêu cầu rác mỗi giây, người dùng thật vẫn được trả lời trong 50 ms (p95) | Tấn công từ rất nhiều máy phải chặn ở tường lửa hoặc nhà mạng |
| Người ngoài gửi dữ liệu rác, chuỗi tiêm lệnh | Truy vấn có tham số, JSON lạ bị từ chối; bài thử gửi rác vào mọi đường của API không gây lỗi 5xx | |
| Lấy được file sao lưu | Mã hóa AES-256-GCM, khóa suy từ `master-recovery.key`; sửa, cắt, nối đều bị phát hiện | Lấy được cả thư mục khóa lẫn mật khẩu khóa thì đọc được. Bản sao lưu giữ thêm tối đa 14 ngày những log đã xóa theo hạn lưu |
| Chiếm server rồi xóa bản sao lưu | | Xóa được mọi thứ trong `DLP_BACKUP_DIR`. Phải chép thêm ra nơi server không xóa được |
| Tài khoản của chủ bị chiếm | Cần cả máy đã cấp lẫn khóa bảo mật; khóa từ 5 máy một giờ cần người thứ hai duyệt | Chủ có mọi quyền nên thiệt hại lớn nhất. Giữ máy và khóa bảo mật của chủ cẩn thận |
| CSRF, chiếm cookie | `SameSite=Strict`, CSRF token, cookie `__Host-`, xác thực lại 5 phút | |

## Agent

Điều kiện nền: nhân viên dùng tài khoản **Standard User**. Người có quyền Local Admin luôn gỡ hoặc qua mặt được một agent chạy ở user-mode; khi đó chỉ còn server thấy máy im lặng.

| Kẻ tấn công | Chặn hoặc phát hiện được | Còn lại |
|---|---|---|
| Nhân viên kill `dlp-session` | Dựng lại trong khoảng 1 giây, ghi `agent.tamper` | Lỡ clipboard trong khoảng đó |
| Nhân viên giả tin từ helper hoặc extension | Pipe chỉ nhận tiến trình nằm trong thư mục cài đặt; mỗi loại tin chỉ nhận từ đúng chương trình | Người dùng chiếm hoặc phá tên pipe thì agent tự dựng lại và ghi `agent.tamper`. Chèn mã vào tiến trình helper cùng quyền vẫn gửi được tin giả, nên event có `source` và không dùng một mình để khóa máy |
| Đọc hoặc sửa log trong máy | Spool mã hóa SQLCipher, khóa bọc bằng TPM hoặc DPAPI của SYSTEM; thư mục dữ liệu chỉ SYSTEM và Administrators | Admin chạy mã dưới quyền SYSTEM thì đọc được |
| Chép ổ đĩa sang máy khác để giả máy này | Khóa thiết bị nằm trong TPM, không xuất ra được | Máy không có TPM dùng kho khóa phần mềm của Windows |
| Thêm root CA để chen giữa agent và server | Agent chỉ tin CA trung gian đã ghim, bỏ qua kho CA của Windows | |
| Xóa `.git` rồi `git init` lại để giấu nguồn gốc | So nội dung file với kho công ty có trên máy | Sửa hầu hết các file; hoặc kho gốc chưa từng nằm trên máy này |
| Đổi tên chương trình (`telegram.exe` thành `code.exe`) | | Phân loại theo tên bị qua mặt. Chỉ dùng để ghi log |
| Tắt máy, vào Safe Mode sửa cấu hình | Lần chạy sau so ảnh chụp và báo `snapshot_diff` | Không biết ai làm, lúc nào |
| Gỡ agent | Chỉ gỡ được khi chủ bật "Cho phép gỡ" cho đúng máy (quyền ký số, hạn 1 giờ, gia hạn khi nút còn bật, tự tắt sau 24 giờ) hoặc cấp lệnh có token. Bật nút phải đăng nhập lại và được ghi nhật ký. Lúc nút bật, **bất kỳ ai** có quyền quản trị trên máy đó đều gỡ được | Quản trị viên máy đặt `UPGRADINGPRODUCTCODE` hoặc xóa file trong Safe Mode vẫn gỡ được; server thấy máy im lặng (R-OPS-03) |
| Chiếm server hoặc database rồi đẩy chương trình lạ | Bản cài phải có chữ ký của khóa phát hành cất ngoài server | Lộ khóa phát hành thì phải đổi qua GPO |
| Quản trị viên database xóa hay viết lại log | Server tự kiểm mỗi ngày và báo chủ; `verify-chain` đối chiếu kho WORM | Đoạn chưa kịp neo (tối đa 10 phút); chưa cấu hình kho thì không phát hiện được |
| Chiếm được cả quyền chủ database lẫn khóa ghi kho WORM rồi ghi đè hoặc xóa mốc neo | `verify-chain` luôn đọc phiên bản đầu tiên của mỗi object, thứ Object Lock không cho xóa, và báo tên object bị động vào | Object hết hạn khóa (mặc định 400 ngày) thì xóa được thật |
| Phần mềm diệt virus nhận nhầm agent | | Defender đã chặn bản chưa ký trong máy ảo; MRT (kèm Windows Update) xóa agent dù đã có loại trừ Defender. Bắt buộc ký số và được Microsoft xác nhận báo nhầm trước khi triển khai |
| Đóng phiên ETW (cần admin) | Mở lại trong khoảng 5 giây, ghi `agent.tamper` | Lỡ những gì xảy ra giữa chừng |

### Khả năng thật của agent user-mode

| Khả năng | Mức |
|---|---|
| Phát hiện push, nén, ghi USB, upload qua Chrome/Edge được quản lý | Cao |
| Chặn ghi USB theo lớp thiết bị (Phase 4) | Cao |
| Chặn upload trên trình duyệt có extension (Phase 4) | Cao với cách dùng thông thường |
| Chặn `git push` bằng cách kết thúc tiến trình (Phase 4) | Best-effort, có thể đã gửi một phần |
| Push bằng công cụ dùng libgit2 hoặc JGit | Không thấy như `git push`; chỉ suy từ file đã mở và số byte gửi |
| Nội dung upload qua ứng dụng lạ | Chỉ suy luận từ file đã mở và số byte |
| Chống người có quyền Local Admin | Chỉ phát hiện, không ngăn được |
| Chụp màn hình bằng điện thoại, chép tay | Không |
