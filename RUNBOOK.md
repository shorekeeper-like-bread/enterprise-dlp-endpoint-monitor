# RUNBOOK: vận hành hệ thống DLP

Dành cho người trực hệ thống. Mọi lệnh `dlpctl` cần `DLP_DATABASE_URL`, lệnh đụng tới khóa cần thêm `DLP_KEY_DIR` và `DLP_KEY_PASSPHRASE`.
`-actor` là `user_id` của người chịu trách nhiệm, in ra bởi `admin-add`; mọi thao tác được ghi vào `admin_actions` dưới tên người đó.

## 1. Bảng tra nhanh

| Tình huống | Làm gì |
|---|---|
| Nhân viên gọi vì máy bị khóa oan, server còn chạy | Mở từ dashboard, tab Khóa máy |
| Máy bị khóa, máy hoặc server mất mạng | Mục 4: mã mở khóa offline |
| Một luật khóa nhầm hàng loạt | Cầu dao tự ngắt luật. Mở từng máy, sửa luật, xem mục 4 |
| Nhật ký server báo "chưa nối được PostgreSQL" | Bật PostgreSQL, server tự nối lại, không cần khởi động lại. Máy trạm giữ log và gửi bù |
| Mất database | Mục 5 |
| Mất server, còn database | Mục 6 |
| Lộ khóa hoặc sắp hết hạn CA | Mục 7 |
| Báo "Hơn một giờ chưa neo được log" | Kiểm kho S3 và mạng, rồi `dlpctl anchor` |
| Báo "Chưa tự kiểm được nhật ký" | Xem dòng `tự kiểm nhật ký` trong nhật ký của server. Thường do kho S3 không đọc được. Sửa xong chạy `dlpctl verify-chain -worm-days 8` |
| Báo "Không tạo được phân vùng log" | Kiểm dung lượng ổ và quyền role. Hết phân vùng thì server ngừng nhận log; máy trạm giữ log trong spool và gửi bù |
| Báo "Sao lưu tự động bị lỗi" | Xem dòng `sao lưu` trong nhật ký của server. Thường do hết ổ, mất ổ mạng hoặc `pg_dump` cũ hơn PostgreSQL. Sửa xong chạy `dlpctl backup` |
| Báo "Địa chỉ … thử sai mã kích hoạt máy" | Hỏi người ngồi ở địa chỉ đó. Người của mình gõ nhầm thì đợi 15 phút; không phải thì có kẻ đang dò, chặn địa chỉ ở tường lửa. Người đang dùng web không bị ảnh hưởng |
| Báo "Địa chỉ … thử sai mã cài phần mềm" | Thường là nhiều máy còn cầm mã cài hết hạn: tải lại file cài mới cho các máy đó. Không phải thì như dòng trên |
| Chủ mất máy hoặc xóa cookie nên không vào được web | `dlpctl owner-machine`, mục 2 |
| Sự cố R-OPS-03 | Máy đang chạy bỗng im lặng quá 15 phút, không báo tắt. Gọi nhân viên hỏi; kiểm nhật ký khi máy lên lại |
| Sự cố "Chuỗi log … rẽ nhánh" | Máy gửi nội dung khác cho log server đã nhận: máy được khôi phục từ bản sao lưu hay snapshot, hoặc có người sửa log. Server ngừng nhận log của máy đó. Hỏi rõ nguyên nhân trước, rồi làm mục 9 "Ghi danh lại" |
| Báo "Tự kiểm thấy … chỗ nhật ký không khớp", hoặc `verify-chain` báo lỗi | Mục 8. Không sửa gì trong DB trước khi chụp lại bằng chứng |

## 2. Cài đặt lần đầu

1. Trên server: `dlpctl init-keys -name "Tên công ty" -hosts dlp.congty.vn,10.0.0.5`. Lệnh in ra `CA_PINS` và `RELEASE_KEY`.
2. Chuyển mọi file `OFFLINE-*.key` sang thiết bị cất trong két rồi xóa khỏi server. Chép `master-recovery.key` và mật khẩu khóa vào phong bì niêm phong: **mất chúng là mất đường mở khóa khi server chết**.
3. `dlpctl migrate` bằng tài khoản chủ sở hữu database. Tạo tài khoản cho server: `CREATE ROLE dlp_server LOGIN PASSWORD '...' IN ROLE dlp_app`. Server không được chạy bằng tài khoản chủ sở hữu.
4. Tạo chủ hệ thống, làm **một lần**: `dlpctl admin-add -role owner -name "..." -email <email đăng nhập> -url https://dlp.congty.vn`. Lệnh in ra `user_id` và một đường dẫn kích hoạt. Mở đường dẫn đó trên máy tính của chủ rồi đăng nhập. Hệ thống chỉ có một chủ; từ lúc này không tạo được quản trị viên bằng `dlpctl` nữa.
5. Đặt biến môi trường (bảng trong `HANDOFF.md`), gồm kho WORM: `DLP_WORM_URL=s3://bucket/dlp?endpoint=https://s3.congty.vn`, `DLP_WORM_ACCESS_KEY`, `DLP_WORM_SECRET_KEY`, `DLP_WORM_RETENTION_DAYS` (mặc định 400). `DLP_BROWSER_EXTENSION` (dạng `<id>;<update url>`) để lệnh cài kèm luôn extension. Bucket phải bật Object Lock; tài khoản ghi chỉ cần `s3:PutObject`, `s3:PutObjectRetention`, `s3:GetObjectVersion`, `s3:ListBucketVersions`, `s3:GetBucketObjectLockConfiguration`, `s3:GetBucketLocation`, không cấp quyền xóa. Quản trị viên database không được có quyền trên bucket.
   **Sao lưu tự động:** `DLP_BACKUP_DIR` là thư mục chứa bản sao lưu, `DLP_PG_DUMP` là đường dẫn `pg_dump` (bản bằng hoặc mới hơn PostgreSQL). Chọn thư mục ở **ổ khác hoặc máy khác** với database. Chưa đặt thì server vẫn chạy nhưng không sao lưu gì.
6. Chạy `dlp-server`, đăng nhập dashboard, chạy `dlpctl anchor` để chắc kho WORM ghi được. Đặt cho cả PostgreSQL và `dlp-server` tự chạy khi bật máy, tự chạy lại khi dừng. Không cần xếp thứ tự: `dlp-server` tự chờ PostgreSQL.
   **Không tắt `fsync` hay `synchronous_commit` của PostgreSQL** để cho nhanh: máy trạm xóa log ngay khi server báo đã nhận, nên mất điện là mất log thật.

**Đăng nhập bằng Google Workspace: đặt Keycloak ở giữa, không nối thẳng.** Trước khi khóa máy, server bắt đăng nhập lại (`prompt=login`) và đòi bằng chứng đã dùng khóa bảo mật (`amr`). Theo tài liệu Google ngày 24/12/2026, Google không hỗ trợ đăng nhập lại, còn `amr` và `auth_time` chỉ có khi ứng dụng đã được Google xác minh và bật trong cài đặt. Các bước dưới đây **chưa thử với hệ thống thật**:

1. Google Cloud Console: tạo OAuth client loại Web, redirect URI là địa chỉ broker mà Keycloak hiện ra. Google đòi HTTPS và tên miền thật, không nhận IP hay `.local`.
2. Keycloak: thêm Google làm identity provider, chỉ nhận tài khoản thuộc tên miền công ty.
3. Keycloak: thêm bước WebAuthn bắt buộc sau khi đăng nhập Google, và mapper đưa `amr` vào ID token với giá trị `webauthn`.
4. Keycloak: bật "Trust Email" cho Google để ID token có `email_verified: true`. Server nhận ra người dùng bằng email ở lần đăng nhập đầu, sau đó bằng `sub`.
5. Server: `DLP_OIDC_ISSUER` là địa chỉ realm của Keycloak.
6. Kiểm trước khi dùng: tài khoản không có khóa bảo mật phải bị từ chối, và khóa máy sau 5 phút phải bắt chạm khóa lại. Không nới `DLP_OIDC_AMR` để cho qua.

**Cho người khác xem.** Chỉ chủ làm được, ở trang Quyền truy cập → Thêm người xem: điền tên, email, chọn phòng ban, đặt tên máy. Gửi đường dẫn vừa nhận cho người đó, mở trên đúng máy sẽ dùng, trong 24 giờ.

- Quyền gắn với trình duyệt trên máy đó. Xóa cookie hoặc đổi trình duyệt thì phải cấp mã mới. Mỗi trình duyệt chỉ dùng cho một tài khoản.
- Máy không có mã chỉ thấy ô nhập mã, kể cả khi biết địa chỉ và mật khẩu.
- Chủ mất máy hoặc đổi máy: trên server, `dlpctl owner-machine -name "Laptop mới" -url https://dlp.congty.vn`, vào được rồi thu hồi máy cũ.

**Cài agent lên máy nhân viên:**

1. Trang Máy và nhân viên → Tạo mã cài, chọn phòng ban → **Tải file cài** (`cai-dat-<phòng ban>.cmd`). Một file dùng cho nhiều máy, tới khi hết số máy hoặc hết hạn.
2. Chép file đó và `dlp-agent.msi` vào cùng một thư mục trên máy nhân viên. Đừng chạy từ ổ mạng đã gán chữ cái: sau khi xin quyền quản trị, Windows không thấy ổ đó.
3. Bấm đúp, chọn Yes ở hộp thoại quyền quản trị. Lỗi thì xem `%TEMP%\dlp-agent-install.log`.

Cài hàng loạt: đẩy hai file qua GPO hoặc Intune và chạy `cai-dat-....cmd /quiet`, hoặc dùng câu lệnh một dòng trong cùng hộp thoại:

```
msiexec /i dlp-agent.msi /qn SERVER_ADDR=dlp.congty.vn:8443 SERVER_NAME=dlp.congty.vn CA_PINS="..." RELEASE_KEY=... ENROLL_TOKEN=...
```

- Máy cài xong tự hiện ở tab Mới cài, kèm hãng, đời máy, cấu hình (CPU, RAM, ổ đĩa, card màn hình, bản Windows), tài khoản và tên người đang đăng nhập. Chủ xem lại rồi xác nhận. **Trước khi xác nhận, máy chưa gửi nhật ký nào.**
- **Cài lại Windows cho máy đã có trong danh sách:** cứ cài agent như máy mới. Máy hiện ở tab Mới cài với nhãn "Máy cài lại, thay cho ..."; xác nhận thì bản ghi cũ tự nghỉ, nhật ký cũ vẫn giữ. Nhãn "Cần xem lại, trùng với ..." thì mở Chi tiết đọc lý do: máy cũ còn đang gửi tín hiệu thì có thể là hai máy khác nhau, server không cho thay cho tới khi máy cũ im 45 giây hoặc chủ cho nó nghỉ. Máy đã **thu hồi** thì cài lại không hiện, phải "Cho nghỉ hẳn" trước.
- Tên máy: lúc xác nhận, máy được đặt theo tên nhân viên (bỏ chọn được). Đổi lại lúc nào cũng được bằng nút bút chì. Chỉ đổi tên hiển thị trên web; file nhật ký xuất ra và gói bằng chứng vẫn ghi tên trong Windows.
- Chỉ xác nhận khi nhân viên đã ký nhận thông báo giám sát. Hệ thống hỏi điều này một lần cho mỗi nhân viên.
- Nhân viên dùng **tài khoản Windows thường** (Standard User). Tài khoản thường không dừng, sửa, gỡ được agent. Người có quyền quản trị trên máy thì vẫn phá được bằng cách vào Safe Mode; khi đó máy im lặng và chủ nhận cảnh báo sau 15 phút.
- MSI và mọi exe phải **ký số bằng chứng thư ký mã của công ty**. Bản chưa ký bị Microsoft Defender chặn (xem mục 9).
- Mặc định agent chỉ ghi "sẽ khóa". Khóa thật cần cả `ENFORCEMENT=live` và file `C:\ProgramData\DLP\ALLOW_ENFORCEMENT`.
- Lộ trình: 10 máy IT hai tuần → 10% ở chế độ theo dõi hai tuần → 100% theo dõi → bật khóa từng luật.

## 3. Việc định kỳ

| Chu kỳ | Việc |
|---|---|
| Mỗi ngày | Server tự sao lưu vào `DLP_BACKUP_DIR`: file `dlp-<ngày>-<giờ UTC>.dlpbak`, đã mã hóa, đọc lại kiểm tra ngay sau khi ghi, giữ 14 bản. Hỏng thì có báo động trên web. Sao lưu ngoài lịch, ví dụ trước khi nâng cấp: `dlpctl backup` |
| Mỗi tuần | Chép bản mới nhất ra nơi server không xóa được (ổ rời, máy khác). Kẻ chiếm được server xóa được cả thư mục sao lưu |
| Mỗi ngày | Server tự kiểm nhật ký có bị sửa hay không: 15 phút sau khi khởi động, rồi cách 24 giờ. Không khớp thì báo động trên web. Muốn kiểm ngay: `dlpctl verify-chain -worm-days 8`, ba triệu event mất khoảng 3 phút |
| Mỗi tháng | Chạy `dlpctl verify-chain` từ **máy khác** có quyền đọc database và kho. Kẻ chiếm được server tắt được phần tự kiểm |
| Mỗi tháng | `dlpctl purge-expired` xem trước, rồi thêm `-yes -actor ...` để xóa thật (mặc định SECURITY 180 ngày, WEB 90 ngày). Auditor xem nhật ký quản trị: ai xem live và nhật ký web nhiều nhất |
| Mỗi quý | Khôi phục thử bản sao lưu vào máy khác; mở thử một máy bằng mã offline; `dlpctl key-status` |

## 4. Mở máy

**Bằng mã, khi máy hoặc server mất mạng.** Nhân viên đọc mã thử thách trên màn hình khóa. Gọi lại số nội bộ để xác minh đúng người, rồi:

- Còn dashboard: trang máy → Khóa máy → "Cấp mã mở khóa offline".
- Mất cả server: trên máy giữ khóa, `dlpctl recovery-code -device <device_id> -challenge <mã>`. Lệnh này không cần database.

Mã chỉ dùng một lần, chỉ cho máy đó. Có mạng lại, máy không bị khóa oan vì server nhận mốc mở trước khi gửi lệnh tồn đọng.

**Luật khóa nhầm.** Một luật tự khóa quá 3 máy hoặc 2% số máy trong 10 phút thì hệ thống tự hạ luật đó về theo dõi. Máy đã khóa vẫn khóa: mở từng máy, đánh dấu sự cố là báo giả, sửa luật rồi phát hành lại.

**Agent hỏng mà máy vẫn bị cô lập.** Mở cửa sổ lệnh bằng quyền quản trị, vào thư mục cài đặt, dùng được cả trong Safe Mode: `dlp-rescue status` để lấy mã thử thách, `dlp-rescue unlock <mã>` để mở, `dlp-rescue cleanup` nếu mở rồi mà mạng vẫn bị chặn.

## 5. Khôi phục database

1. Tắt `dlp-server`. Máy trạm tự giữ log, không mất gì trong lúc này.
2. Giải mã bản sao lưu trên máy có thư mục khóa: `dlpctl open-backup -file dlp-<ngày>.dlpbak -out dlp.dump`. Khóa suy từ `master-recovery.key`, nên **mất file đó hoặc mật khẩu khóa là không mở được bản sao lưu nào**. File `.dump` chứa dữ liệu cá nhân chưa mã hóa, xóa ngay khi khôi phục xong. Tạo database trống. Khôi phục sang cụm PostgreSQL khác thì tạo trước các role, vì `pg_dump` không mang theo: `CREATE ROLE dlp_app NOLOGIN; CREATE ROLE dlp_scoped NOLOGIN; GRANT dlp_scoped TO dlp_app WITH INHERIT FALSE, SET TRUE;` và tài khoản của server ở mục 2. Rồi `pg_restore --no-owner -d <URL chủ sở hữu> dlp.dump`.
3. `dlpctl after-restore -actor ... -reason "Hỏng ổ đĩa, dùng bản sao lưu ngày ..." -days 30`. **Phải chạy trước khi bật server.** Không khai báo thì server từ chối log của mọi máy đã đi xa hơn bản sao lưu.
4. Bật server, rồi làm lại những gì đã xảy ra sau bản sao lưu:
   - **Thu hồi lại** các máy đã thu hồi, cho nghỉ. Bản sao lưu coi chúng còn hợp lệ.
   - Phát hành lại policy. Server tự chọn số phiên bản cao hơn bản máy đang giữ.
   - Kiểm trạng thái khóa của từng máy trên dashboard.
5. `dlpctl verify-chain`. Đoạn log nằm giữa bản sao lưu và lúc hỏng được báo là "mất đã khai báo", mỗi máy chỉ được một lần. Lỗi khác là có người sửa.

## 6. Dựng lại server

Khôi phục thư mục khóa từ bản niêm phong, `dlpctl issue-server -hosts ...` nếu đổi tên miền hoặc IP, rồi chạy `dlp-server`. Máy trạm ghim CA nên không cần cài lại. Mất cả thư mục khóa thì mọi máy phải ghi danh lại.

## 7. Xoay CA và khóa ký

Bộ khóa luôn có sẵn khóa dự phòng mà máy trạm đã tin từ trước, nên xoay không làm máy nào mất kết nối.

1. `dlpctl key-status`. `old_trust` phải bằng 0; máy lâu không lên mạng thì chờ hoặc cho nghỉ.
2. `dlpctl rotate-keys -actor ... -what signing -out D:\khoa-moi` (hoặc `-what ca`).
3. Trỏ `DLP_KEY_DIR` sang thư mục mới, khởi động lại server. Cất các file `OFFLINE-*.key` mới vào két.
4. Chờ `key-status` về 0 hết, chạy `dlpctl retire-keys -actor ...`, khởi động lại, hủy thư mục cũ.

Khóa đã lộ thì dùng `-force` ở bước 2 và 4: máy chưa theo kịp phải ghi danh lại. Máy tắt suốt **hai** lần xoay CA phải gỡ và cài lại.

**Khóa phát hành** (`OFFLINE-release.key`) không xoay được từ server, đó là chủ ý: chiếm được server cũng không cài được chương trình lạ. Muốn đổi thì đặt giá trị mới cho `HKLM\SOFTWARE\DLP\release_key` qua GPO.

## 8. Khi nghi log bị sửa

1. `dlpctl verify-chain` chỉ ra `device_id`, `stream`, `seq`. Lưu nguyên đầu ra.
2. Chụp lại database (`pg_dump`) và danh sách tài khoản có quyền chủ sở hữu, trước khi sửa bất cứ gì.
3. Dòng `có người ghi đè hoặc xóa object trong kho WORM` nghĩa là khóa S3 của server đã lộ: thu hồi khóa đó ngay. Kết quả đối chiếu vẫn đúng vì lấy từ bản gốc.
4. So với kho WORM: lần neo cuối còn khớp cho biết khoảng thời gian bị sửa.

## 9. Phát hành và gỡ agent

**Bản mới:**

1. Dựng gói: `python scripts/dev.py msi --version 0.3.0`. Ký số các exe và MSI.
2. Trên máy giữ khóa phát hành: `dlpctl sign-release -key OFFLINE-release.key -msi dlp-agent-0.3.0.msi -version 0.3.0`.
3. `dlpctl publish-release -actor ... -msi dlp-agent-0.3.0.msi -rollout 5`.
4. Theo dõi tab "Bản cài agent": số máy đang dùng và số máy cập nhật lỗi. Sau hai ngày không lỗi thì tăng 25, rồi 100. Đặt 0 để dừng.

Máy kiểm bản mới mỗi giờ, không cập nhật khi đang bị khóa. Bản mới không liên lạc được với server trong 5 phút thì máy tự quay lại bản cũ, ghi `agent.update_failed` và thử lại sau 24 giờ.

**Gỡ:** trang máy → tab Thiết bị → bật "Cho phép gỡ phần mềm".

1. Chờ dòng dưới nút đổi thành "Gỡ được ngay". Đó là lúc chính máy đó báo đã nhận, thường trong một hai giây.
2. Trên máy đó: Cài đặt → Ứng dụng → DLP Agent → Gỡ cài đặt. Cần quyền quản trị của Windows.
3. Trang chuyển sang "Đã gỡ phần mềm". Không dùng máy nữa thì cho máy nghỉ.

Gỡ xong thì nút tự tắt; cài lại máy đó thì phải bật lại mới gỡ được. Tắt nút là chặn lại ngay. Quên tắt thì sau 24 giờ nút tự tắt. Máy mất mạng đúng lúc tắt nút thì vẫn gỡ được trong tối đa 1 giờ. Máy đang khóa thì phải mở khóa trước.

Chưa bật nút mà bấm gỡ thì Windows hiện "There is a problem with this Windows Installer package" và giữ nguyên phần mềm. Đó là bị chặn, không phải gói cài hỏng.

Gỡ xong còn thư mục `C:\ProgramData\DLP` (danh tính máy và log chưa gửi). Muốn sạch hẳn thì xóa thư mục này bằng quyền quản trị.

Máy hỏng mạng nên không nhận được nút: "Gỡ khi máy không nối được" ở cùng chỗ, hoặc `dlpctl uninstall-token -device <id>` khi server cũng chết. Lệnh nhận được hạn 1 giờ, chỉ dùng cho máy đó: `msiexec /x dlp-agent.msi UNINSTALL_TOKEN=...`.

**Phần mềm diệt virus.** Agent đọc sự kiện hệ thống, chạy quyền SYSTEM và khóa máy, nên dễ bị nhận nhầm là mã độc. Trước khi triển khai:

1. Ký số bằng chứng thư ký mã của công ty.
2. Gửi file bị nhận nhầm cho Microsoft tại trang "Submit a file for malware analysis", loại "incorrectly detected".
3. Trong lúc chờ, đội bảo mật có thể tạo loại trừ qua Intune hoặc GPO theo **chứng thư ký** hay đúng đường dẫn cài đặt. Không loại trừ cả ổ, cả `Program Files`, và không tắt Defender.

**Loại trừ Defender là chưa đủ.** Công cụ gỡ phần mềm độc hại của Microsoft (MRT, chạy kèm Windows Update hằng tháng) không theo danh sách loại trừ. Ngày 23/12/2026, trong máy ảo đã có loại trừ, nó giết `dlp-agentd`, xóa file và gỡ service. Vì vậy **không triển khai bản chưa ký hoặc chưa được Microsoft xác nhận báo nhầm**, kể cả cho nhóm 10 máy đầu.

- Dấu hiệu: máy im lặng trên dashboard ngay sau khi Windows cập nhật; trên máy đó `C:\Windows\debug\mrt.log` có dòng `Removed!` kèm đường dẫn agent.
- Bản dự phòng để quay lui nằm ở `C:\ProgramData\DLP\update\backup`, ngoài thư mục loại trừ. Ngày 24/12/2026 trong máy ảo, Defender xóa `dlp-agentd.exe` ở đó, nên bản cập nhật hỏng **không quay lui được**. Bản chưa ký thì đừng cập nhật tự động.
- Cách cứu: cài đè bằng gói MSI cùng hoặc mới hơn phiên bản, **truyền lại đủ property như lúc cài đầu**. Danh tính máy và log chờ gửi còn nguyên trong `C:\ProgramData\DLP`.

**Ghi danh lại** (máy khôi phục từ bản sao lưu nên chuỗi log rẽ nhánh). Log cũ trên server vẫn giữ nguyên:

1. Bật "Cho phép gỡ phần mềm" cho máy rồi gỡ như mục "Gỡ" ở trên. Máy không gửi được log thì có thể cũng không nhận được nút: dùng lệnh gỡ có token.
2. Bằng quyền admin, xóa `C:\ProgramData\DLP`. Log chưa gửi trong đó sẽ mất; nếu nghi có người sửa log thì chép thư mục này ra làm bằng chứng trước.
3. Trang Máy và nhân viên → Đang giám sát → Sửa → Ngừng quản lý máy này → "Cho nghỉ hẳn", rồi cài agent như máy mới.

**Cài lại Windows trên máy cũ:** cài agent rồi xác nhận ở tab Mới cài, xem mục 2.
