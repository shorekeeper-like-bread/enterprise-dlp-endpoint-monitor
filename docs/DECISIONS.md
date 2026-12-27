# Quyết định nhỏ

- **Quyền ghi danh, duyệt máy, tạo nhân viên:** `policy_admin`. Thu hồi máy: `policy_admin` và `responder`. Ma trận 3.2 chưa nói.
- **`viewer` xem được chi tiết máy**, lượt xem ghi vào `admin_actions`. Xem danh sách fleet thì không ghi.
- **OIDC nối ở lần đăng nhập đầu tiên**, không phải lúc khởi động: IdP hỏng không được làm mất cổng nhận log và lệnh khóa.
- **Server từ chối khởi động** nếu tài khoản DB sửa hoặc xóa được log.
- **Khóa bí mật** lưu trong file mã hóa Argon2id + AES-256-GCM, mật khẩu ở `DLP_KEY_PASSPHRASE`. Khóa mẫu trong SPEC bị từ chối. Interface `Signer` chừa chỗ cho KMS.
- **Gia hạn không thu hồi chứng chỉ cũ**, nó tự hết hạn. Thu hồi ngay sẽ khóa máy ngoài cửa nếu phản hồi bị mất.
- **`max_age` gửi kèm khi đăng nhập** để IdP luôn trả `auth_time`; thiếu `auth_time` hoặc `amr` MFA thì từ chối.
- **Thao tác qua `dlpctl`** cũng ghi `admin_actions`, IP nguồn là `::1`, lý do "Thao tác qua dlpctl".
- Gói `simagent` dùng chung cho `agent-sim` và test, nên giao thức chỉ có một bản client Go.

## Phase 2 (agent)

- **Chưa chấm điểm.** Rule Engine thuộc Phase 4, nên mọi event có `severity=INFO`, `risk_score=0`, `rules=[]`. Việc "không báo động" với đích được phép thể hiện bằng `details.destination_allowed`.
- **Biên dịch bằng GCC (`x86_64-pc-windows-gnu`)**, vì máy không có phần C++ của Visual Studio. SQLCipher và OpenSSL liên kết tĩnh, file exe không cần DLL kèm theo.
- **TLS dùng `ring`**, không dùng `aws-lc-rs`: bản sau cần thêm CMake và NASM. Đổi lại chưa có trao đổi khóa hậu lượng tử.
- **Cấu hình máy nằm ở `HKLM\SOFTWARE\DLP`**, ACL chỉ SYSTEM và Administrators. MSI ghi được trực tiếp nên không cần custom action. Token bị xóa khỏi registry ngay sau khi ghi danh.
- **Service bị dừng đúng cách (mã thoát 0) thì guard không dựng lại**, nếu không IT không nâng cấp hay gỡ được. Bị kill thì mã thoát khác 0 và được dựng lại. Người dùng thường không dừng được service.
- **Nhật ký web gom trong RAM 5 phút.** Agent bị kill thì mất tối đa 5 phút của stream `WEB`; stream `SECURITY` luôn ghi đĩa ngay.
- **Thay đổi hệ thống:** event log và registry chỉ báo "có thay đổi"; giá trị cũ và mới lấy từ so hai ảnh chụp. Tài khoản và file hosts không có thông báo registry nên được kiểm mỗi 60 giây.
- **Luật tường lửa của ứng dụng Store và giá trị IP do DHCP cấp không tính là thay đổi**, vì chúng tự đổi liên tục.
- **Ghi cửa sổ khi đổi chương trình**, không ghi mỗi lần đổi tiêu đề. Gửi từng tiêu đề là việc của chế độ live (Phase 3).
- **Policy Phase 2 là file `policy.json`** trong thư mục dữ liệu, hoặc bản đóng sẵn trong chương trình. Nhận gói ký từ server làm cùng Rule Engine ở Phase 4.
- **MSI tạo bằng crate `msi`** thay cho WiX, không phải tải thêm công cụ.
- **Extension phải lên store hoặc máy phải được quản lý.** Chrome và Edge trên Windows chỉ ép cài extension ngoài store khi máy đã vào domain/Entra ID hoặc được quản lý bằng Chrome Enterprise. Máy lẻ thì phải phát hành trên store (chế độ unlisted). Cần chốt trước khi triển khai thật.
- **Trình duyệt báo `tabs.onUpdated` trước `webNavigation.onCommitted`.** Đếm theo cả hai thì mỗi trang thành hai lượt; `browser-extension/test/real-browser.mjs` giữ lỗi này không quay lại.

## Phase 3 (dashboard)

- **Kênh live không chứa nhật ký web**, vì xem nhật ký web cần lý do. Dòng sự kiện ở tab Trực tiếp chỉ có stream `SECURITY`.
- **Heartbeat thường chỉ gửi tên chương trình đang dùng**, không gửi tiêu đề cửa sổ. Tiêu đề chỉ gửi khi có người đang mở trang chi tiết.
- **Khóa máy thứ 5 trong một giờ** cần responder khác duyệt; đếm theo người khóa, tính cả khóa từng máy.
- **Lệnh mới thay lệnh máy chưa nhận.** Máy offline có mạng lại thì chỉ chạy lệnh cuối. Lệnh đã hủy hoặc bị thay mà máy báo đã làm thì tin máy, vì lệnh có thể đang trên đường truyền.
- **Xác thực lại mở ở cửa sổ phụ** để hộp thoại đang điền không mất.
- **Trạng thái live nằm trong RAM của một tiến trình server.** Chạy nhiều bản server cần thêm kênh chung (LISTEN/NOTIFY).
- **Lọc danh sách thiết bị chạy ở trình duyệt** vì cả đội máy đã nằm trong bộ nhớ để nhận cập nhật live. Hợp với vài nghìn máy.
- **TypeScript 5**, không dùng 7: `openapi-typescript` chưa hỗ trợ bản mới.
- **Trang Luật và policy** làm cùng Rule Engine ở Phase 4.

## Phase 4 (chấm điểm, khóa máy, policy)

- **Event không khớp luật nào giữ INFO, 0 điểm.** Nó vẫn nằm trong log để tra cứu.
- **Mã khôi phục kiểm bằng dấu kiểm suy ra từ khóa**, máy trạm không lưu khóa khôi phục dạng đọc được.
- **Kiểm cô lập mạng bằng địa chỉ dành cho tài liệu** (RFC 5737), không gọi ra dịch vụ thật.
- **Tên desktop khóa sinh ngẫu nhiên** mỗi lần khóa để chương trình khác không mở trước được.
- **Điều kiện bật khóa máy cho một luật:** đủ 14 ngày theo dõi với cùng điều kiện khớp, báo giả dưới 5%, và không có sự cố từ 85 điểm nào bị đánh dấu báo giả (đó là những lần đã suýt khóa nhầm). Đổi điều kiện khớp thì tính lại từ đầu.
- **Phát hành theo % chọn máy cố định theo mã máy**, nên tăng từ 5% lên 25% thì 5% đầu vẫn nằm trong đó. Hạ % không làm máy quay về bản cũ; muốn quay lại thì phát hành bản mới.
- **Cầu dao:** một luật tự khóa quá 3 máy hoặc 2% fleet (lấy số lớn hơn) trong 10 phút thì hệ thống hạ luật đó về theo dõi và phát hành gói khẩn cho mọi máy. Gói khẩn dựa trên gói đã phát hành 100% gần nhất, không dựa trên gói đang thử. Máy đã khóa vẫn khóa, người trực tự mở.
- **Phiên bản policy không được lùi.** Khôi phục DB từ bản sao lưu cũ thì số phiên bản phải tăng vượt bản máy trạm đang giữ, nếu không máy sẽ bỏ qua gói mới.
- **Ngoại lệ có hạn do máy trạm tự bỏ khi hết giờ**, kể cả lúc mất mạng.
- **Lịch sử tự khóa có thể tới chậm hơn trạng thái khóa.** Trạng thái đi bằng kênh lệnh, event đi bằng kênh log, không có thứ tự cố định.

## Phase 5 (gia cố và vận hành)

- **Server tự kiểm nhật ký mỗi ngày, lịch giữ trong bộ nhớ.** Ghi lịch vào DB thì người sửa DB khai được là vừa kiểm. Đổi lại, mỗi lần khởi động lại server là một lần kiểm.
- **Đọc kho WORM theo phiên bản đầu, không theo bản mới nhất.** Object Lock giữ phiên bản chứ không giữ tên: có khóa ghi thì vẫn đặt được bản mới cùng tên. Vì vậy tài khoản S3 cần thêm quyền `s3:ListBucketVersions` và `s3:GetObjectVersion`.
- **Trang web không giả được tin tải file.** Hàm chọn file kiểu mới chỉ nghe được trong thế giới của trang, nên hai script của extension bắt tay bằng tên sự kiện ngẫu nhiên trước khi mã của trang chạy.
- **Kho WORM giữ đầu chuỗi hash, không giữ nội dung log.** Nhỏ, không có dữ liệu cá nhân, vẫn đủ để biết log bị xóa hay viết lại. Kho nhận S3 có Object Lock hoặc thư mục (`file:///`, chỉ để thử).
- **Khôi phục DB phải khai báo** (`dlpctl after-restore`). Mỗi chuỗi chỉ được nối tiếp qua đoạn mất đúng một lần, nên máy trạm không lợi dụng được để giấu log.
- **Xoay khóa dựa vào khóa dự phòng máy đã tin từ trước**, danh sách khóa tin cậy do khóa đang dùng ký.
- **Khóa phát hành bản cài tách khỏi khóa ký lệnh** và không nằm trên server. Chiếm server chỉ ra lệnh khóa được, không cài được chương trình.
- **Máy tự chọn có cập nhật hay không theo phần trăm cố định theo mã máy**, cùng cách với policy. Không cập nhật khi đang khóa.
- **Quay lui bằng cách chép lại bộ file cũ** thay cho `msiexec` hạ phiên bản: chạy được cả khi Windows Installer hỏng. Thời gian chờ tính bằng giờ máy thức, nên gập máy không gây quay lui oan.
- **Watchdog đo treo bằng nhịp ghi vào registry không lưu đĩa**, treo 60 giây thì kill và dựng lại. 60 giây để máy yếu, máy vừa thức dậy không bị kill oan.
- **Token gỡ do chính agent kiểm**, gọi từ một custom action của MSI. Nâng cấp không cần token vì gói mới đã được ký.
- **Fuzz bằng bộ đột biến tự viết** trong test, vì `cargo-fuzz` cần bản nightly và clang mà bản GNU trên Windows không có. Không có phản hồi độ phủ, bù bằng file mẫu thật và số lượng.
- **Bảng mã của phần tóm tắt MSI phải là 1252.** Để UTF-8 thì Windows Installer đọc ra chuỗi rỗng và báo 1620.
- **IdP giả của `dev.py lab`** là chương trình riêng (`cmd/fake-idp`), không nằm trong `dlp-server`.
- **Agent chạy mồi `dlp-lockui` và `dlp-rescue` lúc khởi động** khi đã bật khóa thật. Lần chạy đầu của file lạ có thể bị antivirus giữ lại; nếu rơi vào lúc vừa cắt mạng thì lần khóa đầu chậm hàng chục giây (đo được 24 giây trên máy ảo, sau sửa 0,66 giây).
- **Mỗi bước thi hành khóa có `took_ms`** trong ACK và event, để biết bước nào chậm khi một máy khóa lâu.
- **Dòng nhật ký web có `first_at`** là lúc mở trang lần đầu, vì giờ của event là lúc chốt dòng gom 5 phút.
- **Chỉ ACK "đã khóa" khi màn hình khóa đã vẽ xong** (event `Local\DLPLockUIPainted`), không chỉ khi desktop đã chuyển. Bản đầu chỉ xem desktop nên không thấy màn hình khóa đang sập liên tục.
- **Bản `dlp-lockui` thứ hai trong một phiên chờ sẵn** để thế chỗ khi bản kia chết, thay vì thoát rồi bị dựng lại mỗi 400 ms. Màn hình khóa chết liền ba lần thì dựng lại thưa dần, tối đa 4 giây.
- **Phủ màn hình và cắt mạng chạy song song**, tiến trình và luồng khóa có mức ưu tiên cao. Làm lần lượt thì p95 là 2,03 giây khi máy 4 CPU đang xả log; song song còn 0,63 giây.
- **"Còn mạng" xét cả tuyến lẫn trạng thái cắm của card mạng** (`GetIfEntry2`). Windows giữ bảng định tuyến hơn 20 giây sau khi rút cáp nên chỉ xem tuyến thì hệ số "rút mạng" không bao giờ được áp dụng.
- **Kho gốc của file nén suy từ các file tiến trình đó đọc**, cả trước lẫn sau khi tạo file nén, mỗi thư mục báo một lần, tối đa 16 thư mục. File chép ra USB lấy kho của file nó được chép từ đó.
- **File trên USB được soi sau nửa giây, file khác sau 2 giây.** Chương trình chép còn giữ file thì chờ, tối đa 30 giây rồi vẫn báo, để không ai giấu được việc chép bằng cách giữ file mở.
- **Khi có hàng loạt file mới, file trên USB và file nén được soi trước**; các luồng theo dõi chạy trên mức ưu tiên thường. Nếu không, Windows Update có thể làm báo động đến trễ vài phút.
- **Luật `R-USB-01` tính cả file nén chứa từ 20 file nguồn** ghi thẳng ra USB, đúng mẫu luật ở SPEC 5.2.
- **Google Workspace đi qua Keycloak**, không nối thẳng: Google không cho bắt đăng nhập lại và mặc định không trả `amr`, nên nối thẳng thì phải bỏ yêu cầu xác thực lại trước khi khóa máy.
- **Đăng xuất dừng ở `/signed-out`** thay vì chuyển ngay tới IdP: phiên IdP còn sống sẽ đăng nhập lại tức thì, người dùng tưởng nút hỏng.
- **Trang tổng quan mở đầu bằng "Cần xử lý"**, mỗi máy một dòng với lý do nặng nhất, tính từ danh sách máy có sẵn nên mọi vai trò đều thấy mà không cần thêm quyền đọc log.
- **Một chủ duy nhất**, ép bằng chỉ mục duy nhất trong database. Khi đã có chủ thì mọi quản trị viên khác phải do chủ thêm; `policy_admin` và `auditor` kiểu cũ mất hiệu lực. Chưa có chủ thì hệ thống chạy theo vai trò như trước, để bộ test cũ vẫn còn ý nghĩa.
- **Máy được mở web nhận ra bằng cookie ngẫu nhiên 256 bit**, cấp qua mã 60 bit dùng một lần trong 24 giờ. Trình duyệt không cho biết serial hay tên máy nên đây là cách chắc nhất mà không phải cài chứng chỉ client. Chép cookie sang máy khác thì vẫn dùng được, giống mọi cookie phiên; muốn chặn nữa thì dùng chứng chỉ client.
- **Máy lạ không tải được cả file JavaScript của trang quản lý**, chỉ nhận một trang HTML không có script.
- **Giới hạn phòng ban bằng schema `scoped` gồm các view đã lọc**, mỗi transaction của người bị giới hạn chuyển sang role chỉ đọc được các view đó. Câu truy vấn quên lọc thì vẫn không lộ. Không dùng RLS vì `COPY` vào `audit_logs` không chạy trên bảng bật RLS.
- **Phòng ban của máy nằm ở `devices.department`**, đổi phòng cho nhân viên thì mọi máy của người đó đổi theo.
- **Nhân viên nhận ra bằng tài khoản Windows** (`CONGTY\an.nt`) nên chủ không phải nhập mã nhân viên. Tài khoản đang đăng nhập khác với người được ghi thì trang báo, không tự đổi: một lần mượn máy không được làm lệch log của người khác.
- **Lệnh cài do server dựng sẵn**, gồm địa chỉ, dấu ghim CA và khóa phát hành. Các giá trị này đều công khai trừ mã cài.
- **Thông báo nổi nằm yên tới khi đóng**, không hiện đè lên hộp thoại, và nội dung luôn còn trong chuông.
- **Tên máy chủ đặt là trường riêng (`devices.label`)**, không ghi đè `hostname`. Nhật ký, file xuất và gói bằng chứng giữ tên Windows; hộp thoại khóa máy hiện cả hai để không khóa nhầm.
- **File cài là `.cmd`, không phải `.ps1`**: bấm đúp là chạy, không vướng Execution Policy. File tự xin quyền quản trị bằng hộp thoại của Windows, không lách.
- **Chặn dò mã đếm lần sai, không đếm lượt truy cập.** Cả văn phòng thường ra mạng bằng một địa chỉ; giới hạn theo lượt thì một nhân viên khóa được chủ ra ngoài. Mã kích hoạt máy: 10 lần sai trong 15 phút. Mã cài: 1.000, vì 50 máy cầm mã hết hạn tự thử lại đã tới khoảng 450 lần.
- **Không giới hạn số yêu cầu mỗi giây.** Đã đo trên máy 24 luồng: 81.000 yêu cầu rác mỗi giây từ 64 kết nối, người dùng thật p95 50 ms, gửi log p95 27 ms. Thêm giới hạn chỉ tạo thêm cách khóa nhầm người.
- **Server tự sao lưu bằng chính tài khoản `dlp_app`**, không cầm mật khẩu chủ sở hữu database. Đổi lại `dlp_app` được đọc thẳng các phân vùng log (trước chỉ đọc qua bảng cha, dữ liệu như nhau); quyền sửa, xóa vẫn không có.
- **Khóa sao lưu suy từ khóa khôi phục gốc**, không tạo khóa mới: khóa gốc vốn đã phải cất niêm phong, thêm khóa là thêm thứ có thể mất. Định dạng khối AES-256-GCM có số thứ tự và dấu khối cuối nằm trong nonce, chỉ dùng thư viện chuẩn của Go.
- **Lịch sao lưu nhìn vào file có thật**: bản mới nhất quá 24 giờ thì chép. Tắt bật server không làm lỡ lịch, không cần Task Scheduler.
- **Quét lỗ hổng thư viện bằng OSV** (`scripts/vulns.py`), một nguồn cho cả Go, Rust, npm, không phải cài ba công cụ. Chỉ gửi tên và phiên bản gói công khai.
- **Nút "Cho phép gỡ" dùng lại token gỡ có sẵn**, server gửi xuống agent thay cho người chép tay. Quyền trên máy sống 1 giờ và được gửi lại mỗi 15 phút khi nút còn bật: máy mất mạng lúc chủ tắt nút thì quyền tự hết. Nút tự tắt sau 24 giờ vì quên tắt nghĩa là máy không còn được bảo vệ.
- **Trang chỉ nói "gỡ được" hay "đang chặn" theo lời máy báo**, không theo việc chủ đã bấm, giống quy tắc của nút khóa máy.
- **Bật thì phải đăng nhập lại, tắt thì không**: tắt chỉ làm máy an toàn hơn, không nên có gì cản.
- **Agent báo `agent.uninstalled` rồi mới dừng**, chờ gửi tối đa 5 giây. Không có event này thì gỡ đúng cách trông y như máy bị phá, và chủ nhận báo động nhầm.
- **Quyền gỡ chỉ dùng một lần**: máy báo `agent.uninstalled` thì server tắt nút. Nếu không, máy cài lại trong 24 giờ gỡ tiếp được mà chủ không cho phép.
- **`dlp-server` chờ PostgreSQL không giới hạn thời gian**, chỉ thoát ngay khi sai mật khẩu, tên database hay cú pháp địa chỉ. Sau mất điện, thoát sớm nghĩa là không ai nhận log tới khi có người bật tay.
- **Máy trùng serial với máy đã có luôn phải chờ chủ xác nhận**, kể cả mã cài tự kích hoạt, vì serial do máy tự khai. Bản ghi cũ chạy bình thường tới lúc đó. Chủ đồng ý 25/12/2026.
- **Bản ghi cũ còn gửi tín hiệu trong 45 giây thì server không cho thay.** Máy cài lại thì bản cũ phải im; còn sống tức là hai máy khác nhau hoặc có người khai serial của máy khác.
- **`dlpctl approve-pending` bỏ qua máy trùng serial**, vì lệnh này duyệt hàng loạt mà không ai xem từng máy.
- **Máy đã thu hồi thì cài lại vẫn bị từ chối**, chủ phải cho nghỉ hẳn trước. Thu hồi là chặn, không để người dùng máy tự gửi yêu cầu quay lại.
- **Pipe của agent nhận dòng tới 2 MiB** (trước là 64 KiB), gấp đôi tin dài nhất `dlp-browser-host` nhận. Kéo thả 500 file tên dài vượt 64 KiB: agent bỏ tin mà extension tưởng đã gửi, nhật ký mất không dấu vết. Extension tự cắt địa chỉ ở 2.048 và tiêu đề ở 300 ký tự để một trang không làm tắc hàng đợi.
- **MSI luôn đặt ba chính sách cho Chrome và Edge**: `BuiltInDnsClientEnabled=0`, `DnsOverHttpsMode=off`, `NetworkPredictionOptions=2`, kể cả khi chưa có extension. Hai trình duyệt này mặc định tự phân giải tên miền nên Windows không phát sự kiện DNS nào, và máy chưa có extension sẽ không có nhật ký web. Cài bắt buộc extension và tắt cửa sổ ẩn danh vẫn chỉ đặt khi có `BROWSER_EXTENSION`.
- **Gỡ rồi cài lại thì máy ghi danh lại như máy mới.** Thư mục dữ liệu được giữ khi gỡ nên hồ sơ cũ vẫn còn. Cấu hình có mã ghi danh mới thì agent hỏi server hồ sơ cũ còn dùng được không: còn thì bỏ mã, không còn thì ghi danh lại và tự khởi động lại; spool cũ đổi tên thành `*.hong-<giờ>`. Hồ sơ không bị xóa lúc gỡ, vì gỡ hỏng giữa chừng sẽ làm máy mất giám sát mà không ai biết. Không có mã mới thì máy đã nghỉ không tự vào lại được.
