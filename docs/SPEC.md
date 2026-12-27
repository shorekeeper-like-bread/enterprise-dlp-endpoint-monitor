# MASTER PROMPT: Hệ thống DLP & Giám sát Endpoint nội bộ

Phiên bản đặc tả 1.0. Dán toàn bộ tài liệu này cho AI Coding Agent, hoặc lưu thành `docs/SPEC.md` trong repo và giao từng Phase.

---

## 0. Vai trò, nhiệm vụ và cách làm việc

Bạn là kỹ sư trưởng, thành thạo Rust trên Windows (Win32, ETW, WFP), Go backend, PostgreSQL và React. Bạn xây một hệ thống chống rò rỉ dữ liệu (DLP) cho một công ty phần mềm. Hệ thống chạy trên máy tính **do công ty sở hữu và cấp cho nhân viên**; nhân viên đã được thông báo bằng văn bản về việc giám sát.

Hệ thống gồm ba phần:

1. **Management Server**: nhận log, giữ policy, phát lệnh khóa.
2. **Admin Dashboard**: trang web cho đội bảo mật xem thiết bị, xem hoạt động trực tiếp, tra log, khóa và mở khóa máy.
3. **Endpoint Agent**: phần mềm chạy ngầm trên máy nhân viên. Agent ghi dấu hiệu rò rỉ mã nguồn, **nhật ký truy cập web** và **thay đổi hệ thống**, gửi về server và thực thi lệnh khóa.

### 0.1. Quy tắc làm việc

1. **Làm từng Phase theo mục 7.** Cuối mỗi Phase, chạy toàn bộ tiêu chí nghiệm thu, báo cáo theo mẫu 7.7 rồi dừng chờ người dùng trả lời "OK Phase N". Lý do: lỗi ở phần khóa máy và chuỗi hash rất đắt nếu phát hiện muộn.
2. **Không cài agent, không bật khóa hay cô lập mạng trên máy đang phát triển.** Chỉ làm việc đó trong máy ảo Windows 11 có snapshot. Lý do: một lỗi trong bộ lọc WFP có thể cắt mạng chính máy bạn đang dùng. Bản build debug mặc định `enforcement = "dry_run"`: ghi "sẽ khóa" vào log, không khóa thật. Muốn khóa thật phải có đủ hai điều kiện: `enforcement = "live"` trong cấu hình và file `C:\ProgramData\DLP\ALLOW_ENFORCEMENT` tồn tại.
3. **Kiểm chứng API trước khi dùng.** Tên hàm, GUID, event ID trong tài liệu này là điểm xuất phát; tra tài liệu chính thức và chạy thử trên đúng bản Windows đích. Nếu thực tế khác đặc tả, ghi vào `docs/DEVIATIONS.md` rồi chọn cách gần mục tiêu nhất.
4. **Báo cáo trung thực.** Test trượt thì dán output. Chưa chạy được thì ghi "chưa kiểm chứng" kèm lý do. Không tắt test để có kết quả xanh.
5. **Hỏi khi quyết định khó đảo ngược** và đặc tả chưa nói, ví dụ đổi thuật toán ký hoặc định dạng chuỗi hash. Việc nhỏ thì tự chọn rồi ghi vào `docs/DECISIONS.md`.
6. **Giữ `HANDOFF.md` ở gốc repo**, cập nhật sau mỗi bước đáng kể: đã xong gì, lệnh chạy, việc dở, hướng đã thử nhưng hỏng. Phiên sau đọc file này trước tiên.
7. Khóa phiên bản thư viện bằng lockfile. Lấy bản ổn định mới nhất tại thời điểm bắt đầu, tối thiểu PostgreSQL 17.

### 0.2. Tham số triển khai

Dùng giá trị mặc định nếu người dùng chưa cung cấp, và liệt kê các giá trị còn mặc định trong báo cáo Phase 1.

| Tham số | Mặc định | Ảnh hưởng |
|---|---|---|
| `COMPANY_NAME` | `CongTy` | Tên hiển thị, đường dẫn cài đặt |
| `SERVER_FQDN` | `dlp.congty.local` | Chứng chỉ, cấu hình agent |
| `SERVER_IPS` | bắt buộc nhập | Whitelist khi cô lập mạng |
| `GIT_HOSTS_ALLOW` | `git.congty.vn` | Luật Git |
| `INTERNAL_CIDRS` | `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16` | Soft Lock |
| `FLEET_SIZE` | 500 máy, thiết kế tới 1.000 | Kích thước, load test |
| `DOMAIN_JOIN` | AD hoặc Entra ID | Cài extension trình duyệt tự host (4.7) |
| `OIDC_ISSUER` | Keycloak nội bộ | Đăng nhập admin |
| `RETENTION_SECURITY` / `RETENTION_WEB` | 180 ngày / 90 ngày | Dung lượng, tuân thủ |

### 0.3. Ngoài phạm vi v1

Các mục sau **không làm**. Nếu thấy cần, đề xuất bằng văn bản.

- Ghi phím, chụp hoặc quay màn hình, micro, webcam, đọc nội dung chat hay email.
- Giải mã TLS (MITM proxy).
- Kernel driver. Tính năng cần driver ghi rõ "best-effort" ở 4.10.
- Kỹ thuật ẩn kiểu rootkit: giấu process, giấu service, né antivirus, gây BSOD khi bị kill. Agent chạy ngầm nhưng **nhìn thấy được** (service có tên thật, có biểu tượng khay). Lý do: ẩn mình khiến EDR coi là mã độc và làm mất căn cứ pháp lý về minh bạch.
- Chấm điểm năng suất nhân viên.

---

## 1. Kiến trúc hệ thống

### 1.1. Sơ đồ

```
┌──────────────── MÁY NHÂN VIÊN (Windows) ────────────────┐
│ Session 0 (SYSTEM)              Session người dùng       │
│ ┌──────────────┐ named pipe ┌──────────────────────┐    │
│ │ dlp-agentd   │◄──────────►│ dlp-session (user)   │    │
│ │ watcher,rule,│            │ cửa sổ, clipboard,tray│   │
│ │ spool,khóa   │◄──────────►│ dlp-lockui (SYSTEM)  │    │
│ └─▲──────┬─────┘            └──────────────────────┘    │
│   │      │          native messaging                     │
│ ┌─┴──────┴─┐   ┌──────────────────┐   ┌──────────────┐  │
│ │dlp-guard │   │ dlp-browser-host │◄──│ Extension    │  │
│ │(watchdog)│   └──────────────────┘   │ Chrome/Edge  │  │
│ └──────────┘                          └──────────────┘  │
└────────────┬───────────────────────────┬─────────────────┘
   TCP #1: lệnh + live           TCP #2: audit log
   gRPC, mTLS, cổng 8443         gRPC, mTLS, cổng 8443
             ▼                           ▼
┌──────────────────── dlp-server (1 binary Go) ───────────┐
│ CommandHub │ LiveHub │ Ingest │ Enroll/CA │ Policy │ REST │
└──────┬──────────────────┬───────────────────────┬────────┘
       ▼                  ▼                       ▼
  PostgreSQL       Kho WORM (S3 Object Lock)   Dashboard React
                   neo gốc chuỗi hash          HTTPS + WSS, cổng 443
```

### 1.2. Ba luồng dữ liệu

| | Telemetry & Live | Audit Log | Command & Control |
|---|---|---|---|
| RPC | `Telemetry.Stream` (bidi) | `Audit.UploadBatch` (unary) | `Command.Connect` (bidi, server đẩy) |
| Kết nối TCP | #1 | #2, riêng | #1 |
| Độ bền | Mất được, chỉ giữ bản mới nhất | **At-least-once + khử trùng theo seq** | Lưu DB tới khi có ACK hoặc hết hạn |
| Nhịp | Heartbeat 15 giây; chế độ live tối đa 1 gói/giây | 500 event, 1 MiB hoặc 5 giây, điều kiện nào tới trước; High/Critical gửi ngay | Tức thời |
| Mục tiêu p95 | UI cập nhật ≤ 1,5 giây | Server xác nhận ≤ 2 giây | Bấm khóa tới lúc máy khóa ≤ 2 giây |
| Khi quá tải | Bỏ gói cũ | `RESOURCE_EXHAUSTED` + `retry_after_ms`, agent giữ trong spool | Không bị ảnh hưởng vì khác TCP |

Audit log dùng kết nối TCP riêng để lúc máy xả hàng nghìn log tồn đọng, lệnh khóa không phải xếp hàng sau.

**Live theo nhu cầu.** Bình thường agent chỉ gửi heartbeat. Khi admin mở trang chi tiết máy, server gửi `SetLiveMode{ttl_s:60}` và gia hạn khi trang còn mở; hết TTL thì agent tự về chế độ thường. Cách này giảm băng thông và chỉ theo dõi sát khi có người thực sự xem. Mỗi lần mở được ghi vào `admin_actions`.

**Không mất log mà không cần message broker.** Spool mã hóa trên từng máy chính là hàng đợi bền. Agent chỉ xóa event sau khi server trả `acked_through_seq`, và server chỉ trả sau khi COMMIT. Xử lý một batch trong một transaction:

1. Kiểm tra chữ ký batch bằng khóa công khai của thiết bị.
2. `SELECT last_seq, head_hash FROM audit_chain_heads WHERE device_id=$1 AND stream=$2 FOR UPDATE`.
3. Bỏ event có `seq <= last_seq` (gửi lại do mất ACK). Nếu event đầu tiên còn lại có `seq > last_seq + 1`, trả `OUT_OF_RANGE{expected_seq}` để agent gửi lại từ đó.
4. Tính lại hash từng event. Sai thì **vẫn lưu log**, đặt `broken_at`, mở incident Critical `R-OPS-02`, và nối tiếp chuỗi từ hash agent gửi để các event sau vẫn kiểm được.
5. `COPY` vào `audit_logs`, ghi `audit_batches`, cập nhật `audit_chain_heads`, COMMIT, trả ACK.

Khi kết nối lại, agent chờ theo exponential backoff có full jitter, từ 1 tới 60 giây, để cả công ty có điện lại cùng lúc không đánh sập server.

**Khi nào nâng cấp.** Trên 3.000 máy hoặc 50 triệu event/tháng thì cân nhắc NATS JetStream và ClickHouse. Dưới mức đó hai thành phần này chỉ thêm việc vận hành.

### 1.3. Xác thực và mã hóa

| Lớp | Thiết kế |
|---|---|
| Danh tính thiết bị | Khóa ECDSA P-256 sinh trong TPM qua CNG `Microsoft Platform Crypto Provider`, không xuất được. Không có TPM thì dùng `Microsoft Software Key Storage Provider` và gắn nhãn `key_protection=software` trên UI. |
| Ghi danh | Agent tạo CSR, gọi `Enroll(token, csr, serial, hostname)` qua TLS một chiều có pin. Token 256 bit, hạn 24 giờ, dùng một lần, DB chỉ lưu SHA-256. Token dùng nhiều lần (cài hàng loạt) buộc máy vào hàng chờ `pending` cho admin duyệt. |
| mTLS | TLS 1.3. Chứng chỉ thiết bị hạn 30 ngày, tự gia hạn khi còn 10 ngày. `device_id` nằm trong SAN URI `urn:dlp:device:<uuid>`; server lấy danh tính **từ chứng chỉ**, không tin trường `device_id` trong gói tin, và từ chối nếu hai bên lệch. |
| Máy tắt lâu ngày | Chứng chỉ hết hạn dưới 180 ngày, chưa thu hồi: tầng TLS cho qua nhưng chỉ được gọi `RenewCertificate`. Thiếu nhánh này, máy cất kho 2 tháng sẽ mất liên lạc vĩnh viễn. |
| Pinning | Pin SPKI của **CA trung gian nội bộ**, gồm 1 pin đang dùng và 1 pin dự phòng. Không pin chứng chỉ server vì sẽ hỏng mỗi lần thay. |
| Thu hồi | Kiểm tra `device_certificates.revoked_at` khi mở kết nối; khi thu hồi, đóng ngay các stream đang mở. |
| Ký lệnh | Mọi lệnh và policy ký **Ed25519** bằng khóa riêng, tách khỏi khóa TLS. Chiếm được cổng mạng hoặc chứng chỉ TLS vẫn không khóa được máy. Khóa ký đọc qua interface `Signer`; bản production dùng KMS/HSM hoặc file mã hóa chỉ service account đọc được. |
| Chống phát lại | Agent chỉ nhận lệnh khi: chữ ký đúng, `device_id` khớp, `command_seq > last_applied_command_seq` (lưu trên đĩa), chưa quá `expires_at` theo **giờ server** gửi kèm khi bắt tay. |

Cổng 8443 phải nối thẳng tới `dlp-server`. Không đặt sau reverse proxy kết thúc TLS, vì sẽ mất danh tính chứng chỉ client. Nếu công ty có thiết bị soi TLS thì miễn trừ địa chỉ này.

---

## 2. Tech stack và cấu trúc repo

### 2.1. Lựa chọn

| Thành phần | Chọn | Lý do |
|---|---|---|
| Agent | **Rust**, `tokio`, `tonic` + `rustls`, `rustls-cng`, crate `windows`, `rusqlite` (SQLCipher) | Không GC, ít RAM, gọi Win32 trực tiếp. `rustls-cng` cho rustls dùng khóa nằm trong CNG. |
| Server | **Go**, `grpc-go`, `pgx/v5`, `sqlc`, `goose` | Một binary, nhiều kết nối dài hạn rẻ, dễ vận hành |
| DB | **PostgreSQL 17+**, phân vùng, `pg_trgm` | Một DB cho cả metadata và log ở quy mô 500–1.000 máy |
| Kho WORM | Dịch vụ tương thích S3 có Object Lock chế độ compliance | Quản trị DB cũng không sửa được bằng chứng đã neo |
| Dashboard | **React + TypeScript + Vite + Tailwind**, TanStack Router/Query/Table/Virtual | Trang nội bộ không cần SSR; build tĩnh nhúng vào binary Go, khỏi chạy thêm server Node như Next.js |
| Hợp đồng | Protobuf (`buf`) cho agent, OpenAPI 3.1 cho dashboard | Sinh code hai đầu, không lệch kiểu |
| Extension | Manifest V3, TypeScript | Nguồn chính xác nhất cho web và upload |

Ước lượng dung lượng cần kiểm lại ở Phase 1: 500 máy × 500 event SECURITY/ngày × 4 KB ≈ 1 GB/ngày, 180 ngày ≈ 180 GB. 500 máy × 1.000 dòng WEB/ngày × 2 KB ≈ 1 GB/ngày, 90 ngày ≈ 90 GB. Tổng khoảng 270 GB, đã gồm index.

### 2.2. Cây thư mục

```
dlp/
├─ HANDOFF.md
├─ docs/                     SPEC.md, DECISIONS.md, DEVIATIONS.md, THREAT_MODEL.md, RUNBOOK.md
├─ shared-proto/
│  ├─ proto/dlp/v1/          enrollment, telemetry, audit, command, policy (.proto)
│  ├─ openapi/admin.yaml
│  ├─ rules/                 luật mặc định (.yaml) + JSON Schema
│  └─ testvectors/           hash, chữ ký, mã mở khóa: Rust và Go cùng chạy
├─ server/
│  ├─ cmd/dlp-server/        tiến trình chính
│  ├─ cmd/dlpctl/            CLI: tạo CA, cấp mã khôi phục offline, kiểm chuỗi hash
│  ├─ cmd/agent-sim/         giả lập N agent để load test
│  ├─ internal/{enroll,pki,ingest,live,command,policy,incident,admin,anchor,store}/
│  └─ migrations/
├─ dashboard-ui/
│  └─ src/{routes,features/{fleet,device,audit,weblog,syslog,lock,rules,admin-log},components,lib}/
├─ endpoint-agent/
│  ├─ crates/
│  │  ├─ core/               event, chuỗi hash, spool, rule engine; không phụ thuộc OS
│  │  ├─ platform/           trait + impl windows/ (sau này linux/, macos/)
│  │  ├─ agentd/  guard/  session/  lockui/  browser-host/
│  ├─ browser-extension/
│  └─ installer/             WiX (MSI)
└─ deploy/                   docker-compose.dev.yml, systemd, GPO/Intune mẫu
```

### 2.3. Hợp đồng gRPC

```proto
service Enrollment {
  rpc Enroll(EnrollRequest) returns (EnrollResponse);                 // TLS một chiều + token
  rpc RenewCertificate(RenewRequest) returns (RenewResponse);         // nhận cả chứng chỉ vừa hết hạn
}
service Telemetry { rpc Stream(stream AgentTelemetry) returns (stream TelemetryControl); }
service Audit     { rpc UploadBatch(AuditBatch) returns (AuditBatchAck); }
service Command   { rpc Connect(stream AgentCommandMsg) returns (stream ServerCommandMsg); }
service Policy    { rpc GetBundle(GetBundleRequest) returns (SignedEnvelope); }

message SignedEnvelope { bytes payload = 1; bytes signature = 2; string key_id = 3; }
message AuditEvent     { uint64 seq = 1; bytes payload = 2; bytes event_hash = 3; bool tombstone = 4; bytes payload_sha256 = 5; }
```

`payload` là **chuỗi byte JSON chuẩn hóa theo RFC 8785**, tạo một lần tại agent. Mọi nơi khác hash và lưu nguyên các byte này, không parse rồi serialize lại. Lý do: Protobuf và `jsonb` không bảo đảm giữ thứ tự byte, nên hash sẽ lệch. Để tránh khác biệt cách in số thực, **mọi số trong payload là số nguyên** (`cpu_permille`, `points_x100`).

---

## 3. Đặc tả Admin Dashboard

### 3.1. Nguyên tắc chung

- Giao diện tiếng Việt, chế độ sáng và tối, mật độ thông tin cao, tối ưu cho 1440 px, dùng được từ 1024 px.
- Trạng thái luôn có **màu + icon + chữ**, không chỉ màu. Đạt tương phản WCAG AA, thao tác được bằng bàn phím.
- Kết nối, khóa và rủi ro là **ba chiều độc lập**. Một máy có thể vừa Offline vừa Đang khóa; đừng gộp thành một enum. Huy hiệu chính trên lưới chọn theo thứ tự: Hard Isolated > Soft Locked > Đang chờ khóa > Critical/High > Online > Offline. Tooltip hiện đủ ba chiều.
- Mọi bảng có đủ trạng thái: đang tải (skeleton), rỗng (kèm gợi ý xóa bộ lọc), lỗi (kèm nút thử lại), mất WebSocket (dải vàng "Dữ liệu dừng lúc 10:32:05, đang kết nối lại").
- Trạng thái lọc nằm trên URL để gửi link cho đồng nghiệp.

Bố cục: thanh trái gồm Tổng quan, Thiết bị, Sự cố, Nhật ký, Luật & Policy, Nhật ký quản trị. Thanh trên gồm ô tìm kiếm toàn cục (`Ctrl K`), số sự cố Critical đang mở, tài khoản.

### 3.2. Quyền

| Quyền | viewer | analyst | responder | policy_admin | auditor |
|---|:-:|:-:|:-:|:-:|:-:|
| Xem fleet | ✓ | ✓ | ✓ | ✓ | ✓ |
| Xem live, log SECURITY | | ✓ | ✓ | | ✓ |
| Xem nhật ký web chi tiết | | ✓ kèm lý do | ✓ kèm lý do | | |
| Khóa, mở khóa, cấp mã khôi phục | | | ✓ | | |
| Sửa luật, whitelist | | | | ✓ | |
| Xem nhật ký quản trị | | | | | ✓ |

Đăng nhập OIDC, bắt buộc MFA chống phishing (WebAuthn). Khóa, mở khóa, cấp mã và sửa luật cần **xác thực lại** nếu lần gần nhất quá 5 phút. Khóa từ 5 máy trở lên cần người thứ hai duyệt.

### 3.3. Tổng quan & Fleet Grid (`/devices`)

```
┌ Online 412 ┬ Offline 76 ┬ Đang khóa 2 ┬ Cảnh báo 9 ┬ Agent mất tín hiệu bất thường 3 ┐
├ [Tìm tên máy, nhân viên, IP, serial] [Trạng thái▾][Phòng ban▾][Rủi ro▾][Phiên bản▾] ┤
│ Trạng thái    Máy         Nhân viên      IP          Đang dùng         Rủi ro  Thấy lần cuối │
│ ⛔ Cô lập     DEV-0142    N. T. An       10.20.4.57  —                 ▇▇▇ 94  vừa xong      │
│ ● Online      DEV-0087    L. V. Bình     10.20.4.12  Visual Studio Code ▁  4   3 giây        │
│ ○ Offline     DEV-0210    P. M. Châu     10.20.7.3   —                 ▃ 31   2 giờ          │
└ Đã chọn 0 máy ─────────────────────────────────────────────── 1–50 / 488 ┘
```

- Ô số liệu phía trên bấm được để lọc. Chuyển qua lại giữa bảng và thẻ; dùng virtual scroll, mượt với 1.000 dòng.
- Online nghĩa là có heartbeat trong 45 giây gần nhất. "Mất tín hiệu bất thường" là máy đang có phiên người dùng hoạt động rồi im lặng mà không gửi sự kiện tắt máy hoặc ngủ; đây là chỉ dấu agent bị can thiệp.
- Menu mỗi dòng: Xem chi tiết, Xem log, Khóa máy.

### 3.4. Chi tiết máy & Live (`/devices/:id`)

Đầu trang: tên máy, nhân viên, ba huy hiệu trạng thái, IP, phiên bản agent, policy, nút **Khóa máy** màu đỏ. Bên dưới là các tab:

| Tab | Nội dung |
|---|---|
| **Trực tiếp** | Trái: ứng dụng đang focus (icon, tên, tiêu đề cửa sổ đã che, đã focus bao lâu), 5 tiến trình tốn CPU nhất, phiên (hoạt động/khóa/rảnh). Phải: dòng sự kiện mới nhất về git, file, USB, mạng, web, hệ thống; tạm dừng được; giữ 200 dòng. |
| **Dòng thời gian** | Log SECURITY theo thời gian, gom theo incident |
| **Nhật ký web** | Bảng thời điểm, trang, tiêu đề, loại trang, thời gian xem, trình duyệt. Biểu đồ nhỏ theo loại trang. Mở tab phải nhập lý do. |
| **Thay đổi hệ thống** | Bảng thời điểm, đối tượng, giá trị cũ → mới, người thực hiện, độ tin cậy; lọc theo nhóm ở 4.8 |
| **Khóa & mở khóa** | Lịch sử lệnh, ACK từng bước, cấp mã khôi phục |
| **Thiết bị** | Phần cứng, chứng chỉ, sức khỏe agent và extension |

Không truyền video hay ảnh màn hình. Chỉ có metadata, dưới 2 KB/giây/máy ở chế độ live.

### 3.5. Audit Log Explorer (`/audit`)

- Bộ lọc: khoảng thời gian (mặc định 24 giờ), nhân viên, máy, mức độ, loại sự kiện: Git, File, USB, Web Upload, Mạng, Clipboard, Tiến trình, **Truy cập web, Thay đổi hệ thống**, Lock Action, Agent. Tìm chuỗi con trên tên file, remote, domain, tiến trình.
- Phân trang bằng cursor `(received_at, device_id, seq)`, không dùng OFFSET.
- Bấm một dòng mở panel phải: chi tiết đã định dạng, luật đã khớp và điểm từng luật, JSON gốc, trạng thái **"Chuỗi hash hợp lệ ✓"** kiểm tra tại chỗ.
- Hiện cả `occurred_at` và `received_at`; lệch trên 5 phút thì có icon cảnh báo giờ máy sai.
- Trang sự cố (`/incidents/:id`): timeline gộp mọi watcher quanh sự cố ±30 phút, ghi chú điều tra, nút "Báo động giả" (tạo đề xuất chỉnh luật), nút "Xuất gói bằng chứng" (event gốc, chữ ký batch, biên nhận neo).
- Tìm kiếm, xem chi tiết và xuất dữ liệu đều ghi vào `admin_actions`.

### 3.6. Quy trình khóa khẩn cấp

Hộp thoại khi bấm **Khóa máy**:

```
Khóa máy DEV-0142 của N. T. An?
( ) Khóa mềm: khóa màn hình, chặn internet, vẫn vào được mạng nội bộ
(•) Cô lập: khóa màn hình, ngắt phiên, chỉ còn kết nối tới máy chủ DLP
Lý do (bắt buộc, tối thiểu 10 ký tự): [__________________________]
Sự cố liên quan: [Tự chọn: Sao chép mã nguồn ra USB, điểm 94 ▾]
Công việc chưa lưu vẫn mở trên máy, không bị đóng.
                                   [Hủy]  [Khóa máy DEV-0142]
```

Sau khi bấm, UI hiện tiến trình theo **trạng thái thật** của `lock_commands`:

| State | UI hiển thị |
|---|---|
| `PENDING`, máy online | Đang gửi lệnh… |
| `PENDING`, máy offline | Máy đang offline. Lệnh sẽ chạy ngay khi máy kết nối lại, hết hạn 25/01. [Hủy lệnh] |
| `DELIVERED` | Máy đã nhận, đang khóa… Quá 10 giây chưa ACK thì chuyển sang cảnh báo |
| `APPLIED` | ✓ Đã khóa lúc 10:32:05 (0,9 giây), kèm danh sách từng bước |
| `PARTIAL` | ⚠ Đã cô lập mạng nhưng chưa khóa được màn hình. [Thử lại] |
| `FAILED`, `EXPIRED` | ✕ Lý do cụ thể. [Thử lại] |
| `CANCELLED`, `SUPERSEDED` | Đã hủy, hoặc đã bị thay bằng lệnh mới hơn hay bằng mã khôi phục |

Tuyệt đối không hiện "Đã khóa" trước khi có ACK `APPLIED`. Admin sẽ ngừng ứng phó nếu tin nhầm rằng máy đã bị khóa.

**Mở khóa online:** responder nhập kết luận điều tra và lý do, xác thực lại, server gửi `UNLOCK` đã ký, chờ ACK. **Mở khóa offline:** nhân viên đọc mã thử thách 8 ký tự trên màn hình khóa; admin xác minh danh tính qua kênh khác (gọi lại số nội bộ), nhập mã vào UI, nhập lý do và nhận mã mở khóa 10 ký tự, chỉ hiện một lần.

### 3.7. API cho dashboard

| Method | Đường dẫn | Ghi chú |
|---|---|---|
| GET | `/api/v1/devices`, `/devices/{id}` | Lọc, cursor |
| GET | `/api/v1/audit-events`, `/audit-events/{event_id}/verify` | Verify tính lại chuỗi hash |
| GET | `/api/v1/devices/{id}/web-visits` | Bắt buộc header `X-Access-Reason` |
| GET | `/api/v1/devices/{id}/system-changes` | |
| GET/PATCH | `/api/v1/incidents/{id}` | |
| POST | `/api/v1/devices/{id}/lock-commands` | Bắt buộc `Idempotency-Key`; body `action, reason, incident_id` |
| POST | `/api/v1/lock-commands/{id}/cancel` | Chỉ khi `PENDING` |
| POST | `/api/v1/devices/{id}/recovery-codes` | Body `challenge, reason` |
| GET/POST | `/api/v1/rules`, `/policy-bundles` | Mỗi lần sửa tạo version mới |
| POST | `/api/v1/enrollment-tokens` | Token chỉ trả về một lần |
| GET | `/api/v1/admin-actions` | Vai trò auditor |
| WS | `/ws/v1` | Client gửi `subscribe{topic}`; topic `fleet`, `device:{id}`, `lock:{id}`; server kiểm quyền từng topic |

Phiên dùng cookie `HttpOnly; Secure; SameSite=Strict`, có CSRF token, kiểm `Origin` khi mở WebSocket. Tiêu đề cửa sổ, tên file, URL đến từ máy nhân viên là **dữ liệu không tin cậy**: luôn render dạng text, không dùng `dangerouslySetInnerHTML`, và khi xuất CSV thì thêm `'` trước ô bắt đầu bằng `= + - @`.

---

## 4. Đặc tả Endpoint Agent

### 4.1. Tiến trình

Service Windows chạy ở **Session 0**, không thấy cửa sổ hay clipboard của người dùng. Vì vậy phải tách tiến trình:

| Tiến trình | Quyền | Nhiệm vụ |
|---|---|---|
| `dlp-agentd.exe` | Service, LocalSystem | ETW, USB, registry, rule engine, spool, mạng, thi hành khóa |
| `dlp-guard.exe` | Service, LocalSystem | Giám sát `agentd`, giữ trạng thái khóa khi `agentd` chết |
| `dlp-session.exe` | Quyền người dùng, mỗi phiên một bản | Cửa sổ foreground, clipboard, gọi `LockWorkStation`, biểu tượng khay |
| `dlp-lockui.exe` | SYSTEM trong phiên người dùng, chỉ chạy khi khóa | Màn hình khóa, nhập mã |
| `dlp-browser-host.exe` | Quyền người dùng, trình duyệt gọi | Cầu nối extension với `agentd` |

- `agentd` nhận `SERVICE_CONTROL_SESSIONCHANGE`, lấy token bằng `WTSQueryUserToken`, chạy `dlp-session` bằng `CreateProcessAsUserW`. Hỗ trợ nhiều phiên và Fast User Switching.
- IPC qua named pipe: `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, ACL chỉ cho SYSTEM và SID của phiên. `agentd` kiểm PID đầu kia bằng `GetNamedPipeClientProcessId`, đường dẫn ảnh và chữ ký số.
- Dữ liệu từ `session` và `browser-host` do tiến trình quyền người dùng gửi nên có thể bị giả. Gắn `source` vào event và không dùng một mình làm căn cứ khóa cứng.

### 4.2. Cài đặt, chạy ngầm, chống tắt

**Điều kiện nền:** nhân viên dùng tài khoản **Standard User**. Người có quyền Local Admin luôn có cách gỡ agent chạy ở user-mode; hãy ghi rõ điều này trong `THREAT_MODEL.md` và hiện nhãn "Người dùng có quyền admin" trên fleet.

1. MSI ký số, cài im lặng qua GPO hoặc Intune. Token truyền qua property nằm trong `MsiHiddenProperties` để không lọt vào log cài đặt. Chương trình đặt ở `C:\Program Files\<COMPANY_NAME>\DLP`, dữ liệu ở `C:\ProgramData\DLP`, ACL chỉ SYSTEM và Administrators.
2. Service `SERVICE_AUTO_START`, recovery action khởi động lại sau 1 giây, 5 giây, 30 giây. SDDL không cho Users dừng, đổi cấu hình hay xóa.
3. Đặt DACL tiến trình để người dùng thường không có `PROCESS_TERMINATE`. `agentd` và `guard` canh nhau qua process handle và heartbeat pipe 2 giây; bên nào chết được dựng lại trong ≤ 3 giây và ghi event `agent.tamper`.
4. `dlp-session` chạy quyền người dùng nên Task Manager kill được. `agentd` dựng lại trong ≤ 2 giây và tăng `R-OPS-01`.
5. Gỡ cài đặt cần token gỡ do server ký, hạn 1 giờ, gắn với `device_id`.
6. Nếu một trong hai service lỗi 5 lần trong 10 phút, dừng dựng lại nhanh, chuyển sang 5 phút/lần và báo server. Vòng lặp crash làm treo máy còn tệ hơn mất giám sát tạm thời.
7. **Lớp phát hiện đáng tin nhất nằm ở server:** máy đang hoạt động bỗng im lặng thì mở incident.
8. Khuyến nghị triển khai kèm: BitLocker + TPM, Secure Boot, mật khẩu UEFI, tắt boot USB, WDAC hoặc AppLocker. Không đăng ký service chạy trong Safe Mode, để IT còn đường cứu máy.
9. Cập nhật: gói ký số, phát theo vòng 5% → 25% → 100%, tự rollback nếu bản mới không gửi heartbeat trong 5 phút.

**Ngân sách tài nguyên:** CPU trung bình ≤ 1,5%, tổng RAM ≤ 120 MB, làm `cargo build` hoặc `npm ci` chậm thêm ≤ 5%. Hàng đợi ETW có giới hạn; tràn thì tăng `etw_events_lost` và báo lên UI, không im lặng bỏ qua.

### 4.3. Nguồn dữ liệu Windows

| Dữ liệu | Nguồn chính |
|---|---|
| Tạo tiến trình + dòng lệnh | Phiên ETW SystemTraceProvider riêng, `LogFileMode = EVENT_TRACE_SYSTEM_LOGGER_MODE`, tên và GUID riêng; lớp `Process_TypeGroup1` có `CommandLine`, `ParentId`, `UserSID`. Không chiếm phiên `NT Kernel Logger` dùng chung. |
| Byte gửi theo tiến trình | Cùng phiên ETW, nhóm sự kiện TCP/IP và UDP/IP (cần UDP vì QUIC) |
| Mở, tạo, đổi tên file | ETW `Microsoft-Windows-Kernel-File`, chỉ bật keyword create, rename, delete; không bật read/write toàn máy |
| Ánh xạ IP → tên miền | ETW `Microsoft-Windows-DNS-Client` |
| Thiết bị cắm vào | `RegisterDeviceNotification` + `SERVICE_CONTROL_DEVICEEVENT`, `IOCTL_STORAGE_QUERY_PROPERTY` |
| Cửa sổ | `SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_OBJECT_NAMECHANGE)` trong `dlp-session` |
| Clipboard | `AddClipboardFormatListener` trong `dlp-session` |

`ParentId` có thể trỏ nhầm do PID được tái sử dụng. Khóa cây tiến trình bằng cặp `(pid, thời điểm tạo)`. Dòng lệnh chứa bí mật: chạy bộ che (4.9) **trước** khi ghi đĩa.

### 4.4. Git & Repo Watcher

- **Kho cần bảo vệ** nhận diện bằng SHA của commit gốc trong policy, hoặc remote thuộc `GIT_HOSTS_ALLOW`. Đọc `.git` bằng thư viện `gix`, không gọi `git.exe` dưới quyền SYSTEM (tránh chạy hook hoặc cấu hình độc hại trong repo). Nhận diện theo commit gốc vẫn đúng khi nhân viên đổi remote.
- **Chống xóa lịch sử:** nhân viên có thể xóa `.git` rồi `git init` lại để đổi commit gốc. Vì blob SHA của Git tính từ nội dung, hãy lập chỉ mục blob SHA của các kho được bảo vệ có trên máy; kho mới trùng ≥ 30% blob được coi là kho bảo vệ. Trùng dưới 5%, không có remote công ty và commit gốc lạ thì là **kho cá nhân**. Khoảng giữa hoặc chưa đọc được thì là **không rõ**.
- **Phát hiện push:** với SSH, tiến trình con có `git-receive-pack` trong dòng lệnh là push, `git-upload-pack` là fetch. Với HTTPS, `git-remote-https <remote> <url>` chứa URL đích; xem tiến trình cha là `git push` hoặc `git send-pack` để phân biệt với fetch. Cách này bắt được cả khi gõ thẳng URL thay vì tên remote, và bắt được IDE nào gọi `git.exe`.
- **Chuẩn hóa URL** trước khi so whitelist: bỏ user:password, cổng mặc định, `.git`; xử lý dạng `git@host:org/repo`, alias trong `~/.ssh/config` và `url.<base>.insteadOf`. So khớp theo host đầy đủ, không so chuỗi con (`git.congty.vn.evil.com` phải trượt).
- Theo dõi thêm `git bundle`, `git archive`, `format-patch` số lượng lớn, `remote add` ra ngoài, sao chép `.git` ra ngoài workspace, sao chép `.env`, `.pem`, `.key`, `id_*`, `*.pfx`, `*.kdbx`.
- **Điểm mù phải ghi rõ:** công cụ dùng libgit2 hoặc JGit không sinh `git.exe`; khi đó dựa vào 4.7.

### 4.5. File & Compression Watcher

- Khi một file mới đóng và ổn định 2 giây, đọc **magic bytes** để nhận zip, 7z, rar, tar, gz, zst bất kể đuôi. Lệch với đuôi file thì ghi `extension_mismatch`.
- Đọc danh mục trong archive (không giải nén), đếm file mã nguồn. Danh mục bị mã hóa thì ghi `archive_header_encrypted` và lấy số file nguồn mà tiến trình nén vừa mở để thay thế.
- **Đánh dấu dòng dõi:** lưu SHA-256 và file ID của archive chứa mã nguồn vào bảng `tainted_files` trong 7 ngày. Khi file đó sang USB hay được upload, dù đổi tên, vẫn nối được về sự kiện nén.
- Sao chép hàng loạt: một tiến trình tạo ≥ 50 file mã nguồn ngoài workspace trong 60 giây.
- Bỏ qua thư mục sinh ra: `node_modules`, `target`, `dist`, `build`, `bin`, `obj`, `.gradle`, `.nuget`, `.venv`, cache của IDE. Nguồn ghi vào thư mục artifact của CI nội bộ khai báo trong policy cũng bỏ qua.

### 4.6. USB / Removable Media Watcher

- Khi cắm: ghi VID, PID, serial, tên, dung lượng, loại bus. So với whitelist thiết bị công ty.
- Policy có hai chế độ. **`block_write`**: đặt `Deny_Write=1` tại `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices` cho lớp Removable Disks `{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` và hai lớp WPD dành cho điện thoại `{6AC27878-A6FA-4155-BA85-F98F491D4F33}`, `{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}`. **`audit`**: cho ghi, ghi log từng file.
- Thiết bị đang cắm có thể chưa nhận policy ngay; phải kiểm chứng trên máy ảo và ngắt rồi gắn lại volume nếu cần. Policy này chặn theo **lớp**, không theo serial. Muốn ngoại lệ theo từng USB thì dùng Defender Device Control, ngoài phạm vi v1.
- Log mỗi file ghi ra USB: tên, kích thước, SHA-256. File trên 512 MB thì hash 1 MB đầu và cuối, đặt `hash_scope="partial"`. USB bị rút trước khi hash xong thì ghi `hash_scope="unavailable"`.

### 4.7. Network, Upload và Nhật ký truy cập web

**Extension trình duyệt** (Chrome, Edge) là nguồn chính, cài bắt buộc bằng policy `ExtensionInstallForcelist`. Trên Windows, extension **tự host** ngoài store đòi hỏi máy được quản lý: tài liệu Google nêu máy phải join Active Directory; với Entra ID hoặc Chrome Enterprise Core thì kiểm chứng lại lúc làm. Máy không join domain thì phát hành dạng unlisted trên Chrome Web Store và Edge Add-ons. Kèm các policy: tắt cửa sổ ẩn danh (`IncognitoModeAvailability=1`, `InPrivateModeAvailability=1`), `DnsOverHttpsMode=off`, chặn gỡ extension.

**a) Nhật ký truy cập web** (stream `WEB`):

- Lấy từ `chrome.webNavigation.onCommitted` của khung chính và `onHistoryStateUpdated` cho trang SPA.
- Mỗi lượt ghi: thời điểm, trình duyệt, host, path, tiêu đề, loại trang, số giây tab thực sự được xem. **Luôn bỏ query string và fragment** vì chúng hay chứa token, từ khóa tìm kiếm, thông tin cá nhân.
- Gom các lượt cùng host + path trong 5 phút thành một dòng, tăng `visit_count`.
- Mức chi tiết theo loại trang, đặt trong policy:

| `detail_level` | Áp dụng | Ghi gì |
|---|---|---|
| `full_path` | Mặc định | Host, path, tiêu đề |
| `host_only` | Mạng xã hội, email cá nhân, tin tức | Chỉ host |
| `category_only` | Ngân hàng, y tế, tôn giáo, công đoàn, tuyển dụng | Chỉ loại trang, không ghi host |

- Trình duyệt không có extension: dùng DNS và ETW để ghi host, đặt `source="dns"`, `detail_level="host_only"`. Đồng thời ghi event `process.unmanaged_browser`.
- Dữ liệu này dùng để điều tra sự cố bảo mật. Bản thân việc xem web không cộng điểm rủi ro.

**b) Phát hiện upload:**

- Content script bắt `change` trên `input[type=file]`, `drop`, `paste` ở capture phase; ghi tên file, kích thước, trang đích. Đối chiếu với `tainted_files` và kho được bảo vệ. Chế độ enforce thì `preventDefault()` và hiện thông báo.
- Ứng dụng ngoài trình duyệt (Telegram, Discord, Zalo, client Drive/Mega/Dropbox): tiến trình **mở file mã nguồn được bảo vệ** rồi gửi ra ngoài ≥ 80% kích thước file đó trong 120 giây. Tương quan này chính xác hơn nhiều so với chỉ thấy ứng dụng đang chạy.
- `scp`, `sftp`, `rsync`, `rclone`, `curl -T/-F`, `ftp`: đọc đích từ dòng lệnh, so whitelist.
- Danh mục đích gồm `cloud_personal`, `chat_external`, `paste_site`, `ai_public`, `file_sharing`. Whitelist luôn thắng danh mục.

### 4.8. System Change Watcher

Ghi mọi thay đổi cấu hình hệ thống vào stream `SECURITY`, loại `SYSTEM_CHANGE`, luôn có giá trị cũ và mới khi lấy được.

| Nhóm | Theo dõi | Nguồn |
|---|---|---|
| Phần mềm | Cài, gỡ, nâng cấp | Khóa registry `Uninstall` (HKLM, WOW6432Node, từng HKU) + log `MsiInstaller` |
| Dịch vụ, driver | Tạo mới, đổi đường dẫn, đổi kiểu khởi động | System log 7045 + registry `Services` |
| Tự khởi động | Run/RunOnce, thư mục Startup, Scheduled Task | `RegNotifyChangeKeyValue`, log `TaskScheduler/Operational` (kênh này có thể đang tắt, phải bật) |
| Tài khoản | Tạo, xóa, thêm vào nhóm Administrators, đổi mật khẩu | Security log 4720, 4726, 4732, 4733, 4724 |
| Phòng vệ | Defender tắt hoặc thêm loại trừ, tường lửa tắt hoặc đổi luật, BitLocker tạm dừng | `Windows Defender/Operational` 5001, 5007; kênh `Windows Firewall With Advanced Security`; WMI BitLocker |
| Mạng | Proxy, DNS, hosts, IP, adapter hoặc VPN mới, bật RDP | Registry, `NotifyIpInterfaceChange`, theo dõi file hosts |
| Chứng chỉ | Thêm root CA | Registry kho `ROOT` |
| Thời gian | Đổi giờ hệ thống, múi giờ | Security log 4616 |
| Nhật ký | Xóa event log | Security 1102, System 104 |
| Phiên | Bật, tắt, ngủ, đăng nhập, đăng xuất, khóa, mở khóa | System log, `SERVICE_CONTROL_SESSIONCHANGE` |
| Hệ điều hành | Cập nhật Windows, đổi tên máy | Log `WindowsUpdateClient`, registry |

- **Snapshot + so sánh:** lúc khởi động và mỗi 6 giờ, chụp trạng thái các nhóm trên và so với lần trước. Nhờ đó vẫn bắt được thay đổi xảy ra khi agent không chạy, ví dụ trong Safe Mode; đặt `detected_by="snapshot_diff"`.
- **Người thực hiện:** event log cho biết tài khoản thì `confidence="event"`; suy từ phiên đang mở thì `"inferred"`; không biết thì `"unknown"`. Không đoán bừa vì dữ liệu này có thể dùng để kỷ luật.
- Event ID khác nhau giữa các bản Windows, nhất là kênh Firewall. Viết test tích hợp cho từng ID trên bản Windows đích.
- Bật audit policy cần thiết bằng `auditpol` theo GUID của subcategory, vì tên hiển thị thay đổi theo ngôn ngữ Windows. GPO của công ty có thể ghi đè, nên mỗi 6 giờ kiểm lại và báo nếu bị tắt.
- Cập nhật Windows và phần mềm do Intune/SCCM đẩy xuống thì ghi ở mức Info.

### 4.9. Cửa sổ, tiến trình, clipboard và che dữ liệu

- Foreground: tên tiến trình, nhà phát hành (chữ ký số), tiêu đề, thời điểm focus. Gom thay đổi tiêu đề 1 giây/lần. Với trình duyệt, bỏ tiêu đề và dùng dữ liệu extension theo `detail_level`.
- Ứng dụng trong danh sách riêng tư (trình quản lý mật khẩu, ngân hàng): tiêu đề thành `[đã ẩn]`.
- Clipboard: phân loại **ngay trong RAM** của `dlp-session`, chỉ gửi loại (`source_code`, `secret`, `other`), số dòng, tiến trình nguồn, ứng dụng hoặc trang được dán vào. **Không lưu và không gửi nội dung.** Bỏ qua khi có định dạng `ExcludeClipboardContentFromMonitorProcessing`.
- **Bộ che (redactor)** là một module duy nhất trong `core`. Mọi chuỗi phải đi qua nó trước khi vào spool: mật khẩu trong URL và dòng lệnh (`--password`, `-p`, `token=`), khóa AWS/GCP/GitHub, JWT, khối PEM, số thẻ. Thay bằng `[REDACTED:<loại>]`. Có bộ test riêng và fuzz test.

### 4.10. Giới hạn của user-mode

Đưa bảng này vào `THREAT_MODEL.md` và nói thẳng với người dùng, không quảng cáo quá khả năng.

| Khả năng | Mức |
|---|---|
| Phát hiện push, nén, ghi USB, upload qua Chrome/Edge được quản lý | Cao |
| Chặn ghi USB theo lớp thiết bị | Cao |
| Chặn upload trên trình duyệt có extension | Cao với cách dùng thông thường |
| Chặn `git push` bằng cách kết thúc tiến trình | Best-effort, có thể đã gửi một phần |
| Nội dung upload qua ứng dụng lạ | Chỉ suy luận từ file đã mở và số byte |
| Chống người có quyền Local Admin | Chỉ phát hiện, không ngăn được |
| Chụp màn hình bằng điện thoại, chép tay | Không |

### 4.11. Offline Buffer và chuỗi hash

- SQLite chế độ WAL, mã hóa SQLCipher. Khóa DB 256 bit ngẫu nhiên, bọc bằng khóa TPM. Không có TPM thì dùng DPAPI **phạm vi tài khoản SYSTEM**; không dùng cờ `CRYPTPROTECT_LOCAL_MACHINE` vì mọi tiến trình trên máy đều giải mã được.
- Ghi event vào spool và cập nhật đầu chuỗi trong cùng một transaction, **trước** khi thi hành hành động chặn.
- Mỗi máy có hai chuỗi độc lập `SECURITY` và `WEB`. Tách ra để hết hạn 90 ngày xóa được log web mà không làm đứt chuỗi bằng chứng bảo mật.

```
genesis       = SHA256("dlp-genesis-v1\n" || device_id || "\n" || stream)
payload_hash  = SHA256(payload_bytes)
event_hash[n] = SHA256("dlp-event-v1\n" || event_hash[n-1] || payload_hash[n])     // 2 hash ở dạng 32 byte thô
batch_sig     = ECDSA_P256_SHA256(device_key,
                "dlp-batch-v1\n" || device_id || "\n" || stream || "\n" || first_seq || "\n" || last_seq || "\n" || hex(head_hash))
```

- Ký theo batch, không ký từng event, vì TPM ký chậm.
- Giới hạn spool 500 MB hoặc 30 ngày. Khi đầy, bỏ theo thứ tự: WEB cũ nhất, SECURITY mức Info, Warning. **Không bỏ High và Critical.** Event bị bỏ để lại **tombstone** `{seq, payload_sha256}` để chuỗi vẫn kiểm được, kèm event `agent.buffer_overflow`.
- Chống chỉnh giờ: mỗi event có `boot_id` và `mono_ms` lấy từ đồng hồ đơn điệu; server lưu thêm `received_at`.
- **Failsafe khi rút mạng:** luật và điểm tính ngay trên agent nên tự khóa được khi offline, theo policy đã ký gần nhất.
- Phạm vi bảo đảm: chuỗi hash giúp **phát hiện** sửa, xóa, chèn log. Kẻ có quyền SYSTEM trên máy vẫn có thể tạo event giả mới trước khi gửi.

### 4.12. Mở rộng Linux và macOS

`crates/platform` khai báo trait: `ProcessEvents`, `FileEvents`, `NetFlow`, `ForegroundWindow`, `RemovableMedia`, `SystemChanges`, `SessionLock`, `NetworkIsolation`, `KeyStore`. v1 chỉ làm Windows; các OS khác trả `Unsupported` và khai trong `capabilities`.

| Trait | Linux | macOS |
|---|---|---|
| Process, File | eBPF hoặc fanotify, auditd | Endpoint Security (cần entitlement Apple duyệt) |
| Foreground | X11; Wayland tùy compositor, có thể không có | NSWorkspace, quyền Accessibility |
| SessionLock | `loginctl lock-session` | MDM hoặc công cụ khóa phiên |
| NetworkIsolation | nftables, bảng riêng | Network Extension (cần entitlement) |
| KeyStore | tpm2-tss | Secure Enclave |

---

## 5. Phát hiện rò rỉ và khóa máy

### 5.1. Rule Engine

Bộ chấm điểm chỉ có **một bản cài đặt, nằm ở agent (Rust)**. Server không tính lại mà chỉ chạy các luật cần nhìn toàn fleet, ví dụ mất tín hiệu, một domain lạ nhận file từ nhiều máy. Hai bản tính điểm sẽ lệch nhau.

```
điểm_luật = base × m_asset × m_context
S(t)      = min(100, làm_tròn( Σ điểm_luật × e^(−Δt / 30 phút) ))
```

- Mỗi luật chỉ tính lần khớp có điểm cao nhất trong cửa sổ, để 500 file không thành 500 lần cộng.
- `m_asset`: kho được bảo vệ 1,5; không rõ 1,0; kho cá nhân 0,2.
- `m_context`: 1,3 nếu mạng bị ngắt trong 10 phút trước đó; ngược lại 1,0.
- Mức của một event là mức của tổng điểm S ngay sau event đó.

| Mức | Điểm | Hành động |
|---|---|---|
| Info | 0–29 | Chỉ ghi log |
| Warning | 30–59 | Ghi log, hiện trên timeline |
| High | 60–84 | Mở incident, báo analyst |
| Critical | 85–100 | Báo khẩn; Auto-Lock nếu đủ điều kiện 5.3 |

### 5.2. Luật mặc định

| ID | Điều kiện | Base | `confirmed_exfil` |
|---|---|--:|:-:|
| R-GIT-01 | Push tới host ngoài whitelist | 60 | ✓ |
| R-GIT-02 | `git bundle/archive` ghi ra ngoài workspace | 25 | |
| R-GIT-03 | `remote add` host ngoài whitelist | 15 | |
| R-FILE-01 | Archive chứa ≥ 50 file mã nguồn | 25 | |
| R-FILE-02 | Archive bị đổi đuôi | 20 | |
| R-FILE-03 | File bí mật chép ra ngoài workspace | 25 | |
| R-USB-01 | ≥ 20 file nguồn hoặc 1 archive đã đánh dấu ghi ra USB | 45 | ✓ |
| R-USB-02 | USB lạ được cắm | 10 | |
| R-NET-01 | Upload file được bảo vệ lên trang ngoài whitelist | 50 | ✓ |
| R-NET-02 | App chat/cloud mở file được bảo vệ rồi gửi ≥ 80% kích thước | 45 | |
| R-NET-03 | `scp/sftp/rclone` tới host lạ | 40 | ✓ |
| R-CLIP-01 | Dán ≥ 200 dòng mã nguồn vào AI công cộng hoặc paste site | 30 | |
| R-CLIP-02 | Dán khóa bí mật ra ngoài | 40 | |
| R-SYS-01 | Tắt Defender, tắt tường lửa, xóa event log | 50 | |
| R-SYS-02 | Cài phần mềm điều khiển từ xa hoặc đồng bộ cloud ngoài danh sách | 20 | |
| R-SYS-03 | Thêm tài khoản vào nhóm Administrators, thêm root CA | 35 | |
| R-OPS-01 | Can thiệp agent (kill, sửa file, sửa service) | 40 | |
| R-OPS-02 | Chuỗi hash hỏng (server) | 85 | |

Ví dụ tính điểm, dùng làm unit test:

| Tình huống | Tính | Kết quả |
|---|---|---|
| Push repo công ty lên `git.congty.vn` | Whitelist, không khớp luật | 0, Info |
| Push dự án cá nhân lên GitHub cá nhân | 60 × 0,2 | 12, Info |
| Push repo công ty lên GitHub cá nhân | 60 × 1,5 | 90, **Critical** |
| Nén repo công ty để gửi QA | 25 × 1,5 = 37,5 | 38, Warning |
| Nén repo, 10 phút sau chép archive ra USB | 45 × 1,5 + 37,5 × e^(−1/3) = 67,50 + 26,87 | 94, **Critical** |
| Rút mạng rồi chép 200 file nguồn ra USB | 45 × 1,5 × 1,3 = 87,75 | 88, **Critical** |
| `cargo build` sinh 5.000 file trong `target/` | Thư mục bỏ qua | 0, Info |

Mẫu luật:

```yaml
rule_id: R-USB-01
version: 2
mode: observe            # off | observe | enforce
on: usb.file_written
when:
  any:
    - { field: tainted, eq: true }
    - { field: source_file_count, gte: 20, within: 5m, group_by: [volume] }
unless:
  - { field: usb.serial, in_list: company_usb }
base: 45
confirmed_exfil: true
message: "Ghi mã nguồn ra thiết bị USB"
```

**Hạn chế báo động giả:**

- Luật mới luôn bắt đầu ở `observe` ít nhất 14 ngày. Chỉ chuyển sang `enforce` khi 14 ngày liên tiếp không có lần "sẽ khóa" nào sai, và tỷ lệ High bị đánh dấu báo giả dưới 5%.
- Ngoại lệ phải có người duyệt, lý do và ngày hết hạn, tối đa 90 ngày.
- Danh sách tiến trình được phép dựa trên **chữ ký nhà phát hành**, không dựa trên tên file, vì đổi tên `7z.exe` thành `code.exe` quá dễ.

### 5.3. Điều kiện Auto-Lock

Agent tự khóa khi thỏa **đồng thời**: `S ≥ 85`; có ít nhất một luật `confirmed_exfil` hoặc hai luật từ hai watcher khác nhau; mọi luật được tính đều ở `enforce`; policy có `auto_lock: true`. Mặc định Auto-Lock là **khóa mềm**. Khóa cứng tự động chỉ khi policy bật riêng `auto_hard: true`, `S ≥ 95` và có `confirmed_exfil`.

**Cầu dao toàn fleet:** nếu cùng một phiên bản luật tự khóa quá 3 máy hoặc 2% fleet (lấy số lớn hơn) trong 10 phút, server phát policy khẩn tắt Auto-Lock của luật đó và báo động. Một luật sai không được phép làm cả công ty ngừng việc.

### 5.4. Khóa nhiều tầng

| | Mức 1: Soft Lock | Mức 2: Hard Isolation |
|---|---|---|
| Màn hình | `LockWorkStation` + Lock Desktop | Như mức 1, thêm `WTSDisconnectSession` |
| Mạng | Chỉ `INTERNAL_CIDRS` và server DLP | Chỉ server DLP và DHCP |
| Ứng dụng đang mở | Giữ nguyên | Giữ nguyên, không logoff để tránh mất dữ liệu và chứng cứ |
| Chặn đăng nhập | Không | Tùy chọn `deny_logon`, xem dưới |
| Mở khóa | Online hoặc mã offline | Online hoặc mã offline |

**Lock Desktop.** Chỉ gọi `LockWorkStation` là không đủ vì nhân viên biết mật khẩu của mình và mở lại được ngay. `agentd` chạy `dlp-lockui` trong phiên người dùng bằng token SYSTEM đã gán `TokenSessionId`, trên desktop riêng tạo bằng `CreateDesktopW` rồi `SwitchDesktop`. Nhân viên đăng nhập lại vẫn thấy màn hình này:

```
Máy tính đã bị khóa bởi bộ phận An ninh thông tin
Công việc đang mở của bạn vẫn được giữ nguyên.
Liên hệ: Hotline nội bộ 1900
Máy: DEV-0142      Mã thử thách: 7K3Q-M9TX
Mã mở khóa: [__________]  [Mở khóa]
```

- `dlp-lockui` viết bằng Win32 thuần, không WebView, không hộp thoại chọn file, không trợ giúp. Nó chạy quyền SYSTEM nên mỗi tính năng thừa là một đường leo quyền.
- Khi nhận sự kiện logon, unlock, kết nối lại phiên mà trạng thái vẫn khóa, `agentd` dựng lại Lock Desktop trong ≤ 1 giây. Phím Ctrl+Alt+Del vẫn hoạt động; Task Manager mở ở desktop thường nên không nhìn thấy, và khi quay lại phải thấy Lock Desktop.
- Gọi `LockWorkStation` qua `dlp-session`. Nếu tiến trình đó không trả lời trong 500 ms thì dùng `WTSDisconnectSession` từ service.

**`deny_logon`** gán quyền `SeDenyInteractiveLogonRight` cho SID nhân viên bằng `LsaAddAccountRights`, dùng được cả với tài khoản domain. Khi bật, nhân viên không vào được phiên nên cũng **không nhập được mã offline** trên Lock Desktop. Vì vậy agent chỉ chấp nhận tùy chọn này khi có `credential_provider_tile` trong `capabilities` (Phase 5): một credential provider thêm ô "Nhập mã mở khóa" ở màn hình đăng nhập. Không cài credential provider **filter**, vì lỗi ở đó có thể chặn mọi người đăng nhập. Luôn loại trừ tài khoản cứu hộ của IT.

**Cô lập mạng bằng WFP** (`Fwpm*`, user-mode):

- Tạo provider và sublayer riêng, weight cao nhất. Chặn ở `ALE_AUTH_CONNECT_V4/V6` và `ALE_AUTH_RECV_ACCEPT_V4/V6`. Quên V6 là lỗ hổng phổ biến nhất.
- Cho phép: loopback; `dlp-agentd.exe` (điều kiện `ALE_APP_ID`) tới `SERVER_IPS:8443`; DHCPv4/v6; ICMPv6 Neighbor Discovery. Thiếu DHCP, máy sẽ hết hạn IP và mất luôn đường nhận lệnh mở khóa.
- **Không cho DNS** ở mức 2, vì DNS là kênh tuồn dữ liệu. Agent kết nối thẳng IP trong policy đã ký và đặt SNI là `SERVER_FQDN`.
- Nếu server chỉ tới được qua VPN, thêm tiến trình và gateway VPN vào policy. Kiểm tra điều này **trước** khi cho phép bật mức 2 cho nhóm máy đó.
- Cờ `BOOTTIME` và `PERSISTENT` không đặt chung trên một filter được. Tạo hai bộ: bộ boot-time phủ khoảng trước khi BFE chạy, bộ persistent phủ sau đó và còn hiệu lực khi agent chết.
- Kết nối đang mở được WFP xét lại ở gói kế tiếp sau khi thêm filter. Test bắt buộc: đang tải file lớn thì khóa, luồng tải phải dừng trong ≤ 2 giây.
- Thêm mọi filter trong một transaction (`FwpmTransactionBegin0`/`Commit0`). Sau khi áp, chạy phép thử: một tiến trình không phải agent kết nối ra ngoài phải thất bại, và kênh tới server phải còn sống. **Nếu mất kênh tới server thì vẫn giữ khóa màn hình, gỡ cô lập về mức 1 và báo `PARTIAL`.**

**Thứ tự thi hành:** kiểm lệnh → ghi trạng thái khóa xuống đĩa → cô lập mạng → khóa màn hình → ngắt phiên → ACK. Cắt mạng trước vì dữ liệu đang chảy ra là thứ khẩn cấp nhất. Bước nào lỗi vẫn chạy tiếp bước sau và báo `PARTIAL`. Áp một lệnh hai lần phải cho cùng kết quả.

### 5.5. Failsafe Unlock

```
K_rec(device) = HKDF-SHA256(ikm = MASTER_RECOVERY_KEY, salt = "dlp-recovery-v1", info = device_id, L = 32)
mac           = HMAC-SHA256(K_rec, "dlp-unlock-v1\n" || device_id || "\n" || challenge)
code          = 50 bit đầu của mac, mã hóa Crockford Base32 → 10 ký tự
```

- `challenge` gồm 8 ký tự Crockford Base32 ngẫu nhiên, sinh mới cho mỗi lần khóa và đổi ngay sau khi dùng. Nhờ vậy mã chỉ dùng được một lần, trên một máy.
- Agent chỉ giữ `K_rec` của chính nó (nhận lúc ghi danh, bọc bằng TPM). Lộ một máy không ảnh hưởng máy khác.
- Nhập sai 5 lần thì chờ 15 phút; bộ đếm lưu trên đĩa, khởi động lại không xóa. So sánh mã bằng hàm thời gian hằng. Chấp nhận chữ thường, dấu gạch, và `O→0`, `I/L→1`.
- **Server chết hoàn toàn:** `MASTER_RECOVERY_KEY` có bản in niêm phong trong két, chia cho 2 người giữ. Chạy `dlpctl recovery-code --device <id> --challenge <c>` trên máy bất kỳ, không cần DB.
- **Agent hỏng khi máy đang khóa:** `dlp-guard` vẫn dựng được `dlp-lockui`. Nếu cả hai hỏng, IT vào Safe Mode bằng khóa BitLocker, chạy `dlp-rescue.exe` với mã khôi phục để gỡ filter và trạng thái khóa.
- Mở bằng mã offline sinh event `lock.unlocked_offline`. Khi có mạng lại, agent báo trạng thái **trước khi** nhận lệnh tồn đọng; server chuyển các lệnh khóa tạo trước thời điểm mở sang `SUPERSEDED` để máy không bị khóa lại oan.
- Không có chế độ tự mở sau N giờ mất mạng, vì rút dây mạng rồi chờ sẽ thành cách vượt rào. Đổi lại, phải có người trực cấp mã 24/7 trước khi bật Auto-Lock.

---

## 6. Database, sự kiện và mẫu JSON

### 6.1. Schema

Migration này đã chạy thử trên PostgreSQL 17. Đã kiểm: role `dlp_app` không sửa, xóa hay truncate được `audit_logs`; chủ sở hữu bảng cũng bị trigger chặn `UPDATE/DELETE`; xóa phân vùng WEB không ảnh hưởng SECURITY.

```sql
-- 0001_init.sql  (PostgreSQL 17+). UUIDv7 do ứng dụng sinh.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE users (
  id             uuid PRIMARY KEY,
  kind           text NOT NULL CHECK (kind IN ('employee','admin')),
  oidc_subject   text UNIQUE,                       -- bắt buộc với admin
  employee_code  text UNIQUE,
  display_name   text NOT NULL,
  email          text,
  department     text,
  admin_role     text CHECK (admin_role IN ('viewer','analyst','responder','policy_admin','auditor')),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  notice_ack_at  timestamptz,                       -- thời điểm nhân viên xác nhận thông báo giám sát
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'admin') = (admin_role IS NOT NULL)),
  CHECK (kind <> 'admin' OR oidc_subject IS NOT NULL)
);

CREATE TABLE devices (
  id                       uuid PRIMARY KEY,
  hostname                 text NOT NULL,
  serial_number            text NOT NULL UNIQUE,
  owner_user_id            uuid REFERENCES users(id),
  os_platform              text NOT NULL CHECK (os_platform IN ('windows','linux','macos')),
  os_version               text NOT NULL,
  agent_version            text NOT NULL,
  capabilities             text[] NOT NULL DEFAULT '{}',
  internal_ip              inet,
  enroll_state             text NOT NULL DEFAULT 'pending'
                           CHECK (enroll_state IN ('pending','active','revoked','retired')),
  last_seen_at             timestamptz,             -- online = last_seen_at trong 45 giây gần nhất
  lock_state               text NOT NULL DEFAULT 'UNLOCKED'
                           CHECK (lock_state IN ('UNLOCKED','SOFT_LOCKED','HARD_ISOLATED')),
  lock_id                  uuid,
  risk_score               smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  policy_version           bigint NOT NULL DEFAULT 0,
  next_command_seq         bigint NOT NULL DEFAULT 1,
  last_applied_command_seq bigint NOT NULL DEFAULT 0,
  created_at               timestamptz NOT NULL DEFAULT now(),
  CHECK ((lock_state = 'UNLOCKED') = (lock_id IS NULL))
);
CREATE INDEX devices_owner_idx ON devices (owner_user_id);
CREATE INDEX devices_last_seen_idx ON devices (last_seen_at);

CREATE TABLE device_certificates (
  serial_hex   text PRIMARY KEY,
  device_id    uuid NOT NULL REFERENCES devices(id),
  spki_sha256  bytea NOT NULL CHECK (octet_length(spki_sha256) = 32),
  not_after    timestamptz NOT NULL,
  revoked_at   timestamptz
);
CREATE INDEX device_certificates_device_idx ON device_certificates (device_id);

CREATE TABLE enrollment_tokens (
  id               uuid PRIMARY KEY,
  token_sha256     bytea NOT NULL UNIQUE,           -- chỉ lưu hash, token hiện đúng 1 lần
  max_uses         int NOT NULL DEFAULT 1 CHECK (max_uses > 0),
  used_count       int NOT NULL DEFAULT 0,
  expected_serial  text,
  require_approval boolean NOT NULL DEFAULT false,
  expires_at       timestamptz NOT NULL,
  created_by       uuid NOT NULL REFERENCES users(id),
  CHECK (used_count <= max_uses),
  CHECK (max_uses = 1 OR require_approval)          -- token dùng nhiều lần phải qua hàng chờ duyệt
);

-- Khóa hàng này (FOR UPDATE) khi nhận batch: vừa chống trùng, vừa giữ thứ tự chuỗi hash.
CREATE TABLE audit_chain_heads (
  device_id  uuid NOT NULL REFERENCES devices(id),
  stream     text NOT NULL CHECK (stream IN ('SECURITY','WEB')),
  last_seq   bigint NOT NULL DEFAULT 0,
  head_hash  bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  broken_at  timestamptz,
  PRIMARY KEY (device_id, stream)
);

CREATE TABLE audit_batches (
  id          uuid PRIMARY KEY,
  device_id   uuid NOT NULL REFERENCES devices(id),
  stream      text NOT NULL CHECK (stream IN ('SECURITY','WEB')),
  first_seq   bigint NOT NULL,
  last_seq    bigint NOT NULL,
  head_hash   bytea NOT NULL CHECK (octet_length(head_hash) = 32),
  signature   bytea NOT NULL,
  key_id      text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  CHECK (last_seq >= first_seq)
);
CREATE INDEX audit_batches_device_seq_idx ON audit_batches (device_id, stream, first_seq);

-- Hai chuỗi log độc lập: SECURITY (lưu 180 ngày) và WEB (lưu 90 ngày, quyền xem hẹp hơn).
CREATE TABLE audit_logs (
  stream         text NOT NULL,                     -- khóa phân vùng cấp 1
  received_at    timestamptz NOT NULL,              -- giờ server, khóa phân vùng cấp 2
  device_id      uuid NOT NULL,
  seq            bigint NOT NULL,
  event_id       uuid NOT NULL,
  batch_id       uuid NOT NULL,
  user_id        uuid,
  occurred_at    timestamptz NOT NULL,              -- giờ máy trạm, có thể sai
  event_type     text NOT NULL,
  category       text NOT NULL CHECK (category IN
                 ('GIT','FILE','USB','WEB_UPLOAD','NETWORK','CLIPBOARD','PROCESS','LOCK_ACTION','AGENT',
                  'SYSTEM_CHANGE','WEB_ACCESS')),
  severity       smallint NOT NULL CHECK (severity BETWEEN 0 AND 3), -- 0 Info,1 Warning,2 High,3 Critical
  risk_score     smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  rule_ids       text[] NOT NULL DEFAULT '{}',
  incident_id    uuid,
  search_text    text NOT NULL DEFAULT '',          -- tên file, remote, domain, tiến trình; đã redact
  details        jsonb NOT NULL,                    -- để truy vấn
  payload_raw    bytea NOT NULL,                    -- đúng các byte agent đã hash; dùng để kiểm chuỗi
  prev_hash      bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  event_hash     bytea NOT NULL CHECK (octet_length(event_hash) = 32),
  PRIMARY KEY (stream, received_at, device_id, seq),
  CHECK ((stream = 'WEB') = (category = 'WEB_ACCESS'))
) PARTITION BY LIST (stream);

CREATE TABLE audit_logs_security PARTITION OF audit_logs FOR VALUES IN ('SECURITY')
  PARTITION BY RANGE (received_at);
CREATE TABLE audit_logs_web PARTITION OF audit_logs FOR VALUES IN ('WEB')
  PARTITION BY RANGE (received_at);
-- Job hằng ngày tạo sẵn phân vùng cho 3 tháng tới; thiếu phân vùng thì INSERT lỗi.
CREATE TABLE audit_logs_security_2027_01 PARTITION OF audit_logs_security
  FOR VALUES FROM ('2027-01-01Z') TO ('2027-02-01Z');
CREATE TABLE audit_logs_web_2027_01 PARTITION OF audit_logs_web
  FOR VALUES FROM ('2027-01-01Z') TO ('2027-02-01Z');

CREATE INDEX audit_logs_device_time_idx ON audit_logs (device_id, received_at DESC);
CREATE INDEX audit_logs_user_time_idx   ON audit_logs (user_id, received_at DESC);
CREATE INDEX audit_logs_risky_idx       ON audit_logs (received_at DESC) WHERE severity >= 2;
CREATE INDEX audit_logs_incident_idx    ON audit_logs (incident_id) WHERE incident_id IS NOT NULL;
CREATE INDEX audit_logs_category_idx    ON audit_logs (category, received_at DESC);
CREATE INDEX audit_logs_search_idx      ON audit_logs USING gin (search_text gin_trgm_ops);

-- Ảnh chụp mới nhất, 1 dòng/máy, ghi đè. UNLOGGED vì mất cũng tự có lại sau 1 nhịp heartbeat.
CREATE UNLOGGED TABLE live_telemetry (
  device_id     uuid PRIMARY KEY,
  observed_at   timestamptz NOT NULL,
  foreground    jsonb NOT NULL,
  top_processes jsonb NOT NULL,
  health        jsonb NOT NULL
) WITH (fillfactor = 70);

CREATE TABLE dlp_rules (
  rule_id      text NOT NULL,
  version      int  NOT NULL,
  mode         text NOT NULL CHECK (mode IN ('off','observe','enforce')),
  definition   jsonb NOT NULL,
  created_by   uuid NOT NULL REFERENCES users(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (rule_id, version)
);

CREATE TABLE policy_bundles (                       -- gói luật + whitelist đã ký, agent tải về
  version     bigint PRIMARY KEY,
  payload     bytea NOT NULL,
  signature   bytea NOT NULL,
  key_id      text NOT NULL,
  rollout_pct smallint NOT NULL DEFAULT 5 CHECK (rollout_pct BETWEEN 0 AND 100),
  created_by  uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
  id          uuid PRIMARY KEY,
  device_id   uuid NOT NULL REFERENCES devices(id),
  opened_at   timestamptz NOT NULL DEFAULT now(),
  max_score   smallint NOT NULL,
  status      text NOT NULL DEFAULT 'open'
              CHECK (status IN ('open','investigating','confirmed','false_positive','closed')),
  assignee_id uuid REFERENCES users(id),
  resolution  text
);
CREATE INDEX incidents_open_idx ON incidents (opened_at DESC) WHERE status IN ('open','investigating');

CREATE TABLE lock_commands (
  id              uuid PRIMARY KEY,
  device_id       uuid NOT NULL REFERENCES devices(id),
  command_seq     bigint NOT NULL,                  -- tăng dần theo máy, chống phát lại
  action          text NOT NULL CHECK (action IN ('SOFT_LOCK','HARD_ISOLATE','UNLOCK')),
  lock_id         uuid NOT NULL,                    -- UNLOCK mang lock_id của lần khóa cần mở
  origin          text NOT NULL CHECK (origin IN ('admin','server_rule','agent_local')),
  requested_by    uuid REFERENCES users(id),
  incident_id     uuid REFERENCES incidents(id),
  reason          text NOT NULL CHECK (char_length(btrim(reason)) >= 10),
  state           text NOT NULL DEFAULT 'PENDING' CHECK (state IN
                  ('PENDING','DELIVERED','APPLIED','PARTIAL','FAILED','EXPIRED','CANCELLED','SUPERSEDED')),
  signed_payload  bytea,                            -- NULL khi agent tự khóa cục bộ
  signature       bytea,
  key_id          text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  delivered_at    timestamptz,
  acked_at        timestamptz,
  ack             jsonb,
  UNIQUE (device_id, command_seq),
  CHECK (origin <> 'admin' OR requested_by IS NOT NULL),
  CHECK (origin = 'agent_local' OR (signed_payload IS NOT NULL AND signature IS NOT NULL AND key_id IS NOT NULL))
);
CREATE INDEX lock_commands_pending_idx ON lock_commands (device_id, command_seq)
  WHERE state IN ('PENDING','DELIVERED');

CREATE TABLE recovery_code_issues (                 -- không lưu mã, chỉ lưu việc đã cấp
  id               uuid PRIMARY KEY,
  device_id        uuid NOT NULL REFERENCES devices(id),
  challenge_sha256 bytea NOT NULL,
  issued_by        uuid NOT NULL REFERENCES users(id),
  reason           text NOT NULL CHECK (char_length(btrim(reason)) >= 10),
  issued_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE admin_actions (
  id          bigint PRIMARY KEY,                   -- cấp trong transaction giữ advisory lock, không hở số
  occurred_at timestamptz NOT NULL,
  actor_id    uuid NOT NULL REFERENCES users(id),
  action      text NOT NULL,                        -- device.view_live, device.lock, audit.search, audit.export...
  target_type text NOT NULL,
  target_id   text NOT NULL,
  reason      text,
  source_ip   inet NOT NULL,
  payload_raw bytea NOT NULL,
  prev_hash   bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  row_hash    bytea NOT NULL CHECK (octet_length(row_hash) = 32)
);
CREATE INDEX admin_actions_actor_idx  ON admin_actions (actor_id, occurred_at DESC);
CREATE INDEX admin_actions_target_idx ON admin_actions (target_type, target_id, occurred_at DESC);

CREATE TABLE chain_anchors (                        -- biên nhận neo ra kho WORM ngoài DB
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  anchored_at timestamptz NOT NULL DEFAULT now(),
  merkle_root bytea NOT NULL CHECK (octet_length(merkle_root) = 32),
  leaf_count  int NOT NULL,
  object_uri  text NOT NULL
);

-- Chống sửa/xóa: lớp 1 là quyền, lớp 2 là trigger, lớp 3 là chain_anchors.
CREATE FUNCTION forbid_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_logs_append_only    BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER audit_batches_append_only BEFORE UPDATE OR DELETE ON audit_batches
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();
CREATE TRIGGER admin_actions_append_only BEFORE UPDATE OR DELETE ON admin_actions
  FOR EACH ROW EXECUTE FUNCTION forbid_mutation();

CREATE ROLE dlp_app NOLOGIN;                        -- role của tiến trình server
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO dlp_app;
GRANT DELETE ON live_telemetry TO dlp_app;
REVOKE UPDATE ON audit_logs, audit_batches, admin_actions, chain_anchors, recovery_code_issues,
  dlp_rules FROM dlp_app;
REVOKE ALL ON audit_logs_security, audit_logs_web, audit_logs_security_2027_01,
  audit_logs_web_2027_01 FROM dlp_app;              -- buộc đi qua bảng cha
```

Ghi chú vận hành:

- **Phân vùng:** job hằng ngày tạo trước 3 tháng, cảnh báo khi còn dưới 1 tháng. Hết hạn thì DROP cả phân vùng bằng role bảo trì riêng, ghi vào `admin_actions` trước khi xóa. Xuất incident đang mở sang kho WORM trước khi DROP.
- **Chủ sở hữu bảng vẫn có thể tắt trigger hoặc DROP.** Vì vậy mỗi 10 phút server tính Merkle root trên mọi `head_hash` mới cùng `row_hash` cuối của `admin_actions`, rồi ghi vào kho WORM. `dlpctl verify-chain` đối chiếu DB với kho này.
- `admin_actions` cũng là chuỗi hash: ghi trong transaction giữ `pg_advisory_xact_lock` để không rẽ nhánh. **Không ghi được `admin_actions` thì thao tác quản trị phải thất bại.**
- **Tombstone** (4.11) lưu thành một dòng có `payload_raw` rỗng và `details = {"tombstone": true, "payload_sha256": "…"}`; `category` là `AGENT` với chuỗi SECURITY, `WEB_ACCESS` với chuỗi WEB. Hàm kiểm chuỗi dùng `payload_sha256` này thay cho hash của `payload_raw`.
- Khi agent tự khóa, server cấp `command_seq` lúc ghi nhận và đặt `origin='agent_local'`.

### 6.2. AgentHeartbeat & LiveActivity

`live` chỉ có khi `mode="live"`.

```json
{
  "schema": "dlp.heartbeat.v1",
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "sent_at": "2027-01-18T03:12:45.120Z",
  "mode": "live",
  "boot_id": "5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95",
  "uptime_s": 18342,
  "agent": {
    "version": "1.4.0",
    "policy_version": 37,
    "capabilities": [
      "etw_kernel",
      "wfp_isolation",
      "lock_desktop",
      "usb_deny_write",
      "browser_ext"
    ],
    "health": {
      "guard": "ok",
      "session_helper": "ok",
      "etw_events_lost": 0,
      "browser_ext": {
        "chrome": "connected",
        "edge": "connected"
      }
    }
  },
  "network": {
    "internal_ip": "10.20.4.57",
    "link": "ethernet"
  },
  "enforcement": {
    "lock_state": "UNLOCKED",
    "lock_id": null,
    "last_applied_command_seq": 11
  },
  "risk": {
    "score": 27,
    "level": "INFO"
  },
  "buffer": {
    "pending_events": 0,
    "oldest_pending_at": null,
    "size_bytes": 49152
  },
  "live": {
    "session": {
      "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
      "state": "active",
      "idle_s": 3
    },
    "foreground": {
      "process_name": "Code.exe",
      "pid": 9124,
      "publisher": "Microsoft Corporation",
      "app_category": "ide",
      "window_title": "payment_service.rs - core-banking - Visual Studio Code",
      "title_redacted": false,
      "focused_since": "2027-01-18T03:09:02.000Z"
    },
    "top_processes": [
      {
        "process_name": "cargo.exe",
        "pid": 11820,
        "cpu_permille": 412,
        "rss_mb": 318
      },
      {
        "process_name": "Code.exe",
        "pid": 9124,
        "cpu_permille": 63,
        "rss_mb": 702
      }
    ],
    "recent_actions": [
      {
        "at": "2027-01-18T03:11:58.402Z",
        "event_type": "git.push",
        "severity": "INFO",
        "summary": "git push → git.congty.vn/core/core-banking (whitelist)",
        "audit_seq": 48210
      }
    ]
  }
}
```

### 6.3. DlpAuditEvent trong một batch

Tình huống: nén kho `core-banking`, 10 phút sau chép archive ra USB. Trên đường truyền, `payload` là byte JSON chuẩn hóa; ở đây trình bày cho dễ đọc.

```json
{
  "schema": "dlp.audit_batch.v1",
  "batch_id": "0194d2b3-6a01-7f3d-9c10-42b8e6d5a719",
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "stream": "SECURITY",
  "first_seq": 48211,
  "last_seq": 48212,
  "prev_hash": "20578f04f50e5b2fc0393639714bc5e5da9d169b5c355e9e4e806dc5dee9db30",
  "head_hash": "84c32bd30c89e17fc0f9eaf1bf27e177a4a795aee64d73defffbe7cac7ffb706",
  "signature": {
    "alg": "ECDSA_P256_SHA256",
    "encoding": "der+base64",
    "key_id": "dev-a747160b1941c7a8",
    "value": "MEUCIQCVVMtB3dF8HCmsNb3Vp6n+/mcEGsCFRHYlzXrbjjxLQwIgEhzRRtiEI8aZjJPMaYEVQ93QIXlEYcyf2sA1Ng3rl7E="
  },
  "events": [
    {
      "event_hash": "555bd521c653b5dadac94f6ff265499e6ce8ca4ca9fa764aa38665bda93b8afa",
      "payload": {
        "schema": "dlp.audit_event.v1",
        "stream": "SECURITY",
        "event_id": "0194d2aa-3e10-7b61-8f20-6a1d94c7e052",
        "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
        "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
        "seq": 48211,
        "occurred_at": "2027-01-18T03:20:10.000Z",
        "boot_id": "5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95",
        "mono_ms": 18787000,
        "event_type": "file.archive_created",
        "category": "FILE",
        "severity": "WARNING",
        "policy_version": 37,
        "rules": [
          {
            "rule_id": "R-FILE-01",
            "version": 3,
            "points_x100": 3750
          }
        ],
        "risk_score": 38,
        "incident_id": null,
        "details": {
          "process_name": "7z.exe",
          "path": "D:\\Temp\\anh-cuoi-nam.7z",
          "detected_type": "7z",
          "extension_mismatch": false,
          "entry_count": 412,
          "source_file_count": 387,
          "protected_repo": "core-banking",
          "size_bytes": 18743296,
          "sha256": "b9c8c686faa00dcd0a833b8079a28c78f0402f43dd19f56ce42eff5b0a2b9d20"
        }
      }
    },
    {
      "event_hash": "84c32bd30c89e17fc0f9eaf1bf27e177a4a795aee64d73defffbe7cac7ffb706",
      "payload": {
        "schema": "dlp.audit_event.v1",
        "stream": "SECURITY",
        "event_id": "0194d2b3-65f2-7a08-b3c4-1e7f5d2096ab",
        "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
        "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
        "seq": 48212,
        "occurred_at": "2027-01-18T03:30:10.000Z",
        "boot_id": "5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95",
        "mono_ms": 19387000,
        "event_type": "usb.file_written",
        "category": "USB",
        "severity": "CRITICAL",
        "policy_version": 37,
        "rules": [
          {
            "rule_id": "R-USB-01",
            "version": 2,
            "points_x100": 6750
          },
          {
            "rule_id": "R-FILE-01",
            "version": 3,
            "points_x100": 2687
          }
        ],
        "risk_score": 94,
        "incident_id": "0194d2b3-6620-7e4b-a7d1-90c25f1e8b3a",
        "details": {
          "process_name": "explorer.exe",
          "volume": "E:",
          "usb": {
            "vendor_id": "0781",
            "product_id": "5581",
            "serial": "4C530001230512118392"
          },
          "file_name": "anh-cuoi-nam.7z",
          "size_bytes": 18743296,
          "sha256": "b9c8c686faa00dcd0a833b8079a28c78f0402f43dd19f56ce42eff5b0a2b9d20",
          "hash_scope": "full",
          "matched_archive_seq": 48211,
          "blocked": false
        }
      }
    }
  ]
}
```

### 6.4. Payload nhật ký web và thay đổi hệ thống

`payload` của một lượt truy cập web, stream `WEB`:

```json
{
  "schema": "dlp.audit_event.v1",
  "stream": "WEB",
  "event_id": "0194d2a1-0b3c-7c44-9e07-d5a8f1c2736e",
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
  "seq": 9051,
  "occurred_at": "2027-01-18T03:14:22.000Z",
  "boot_id": "5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95",
  "mono_ms": 18439000,
  "event_type": "web.visit",
  "category": "WEB_ACCESS",
  "severity": "INFO",
  "policy_version": 37,
  "rules": [],
  "risk_score": 0,
  "incident_id": null,
  "details": {
    "source": "browser_ext",
    "browser": "chrome",
    "host": "stackoverflow.com",
    "path": "/questions/tagged/rust",
    "query_stripped": true,
    "title": "Newest rust Questions",
    "site_category": "dev_reference",
    "detail_level": "full_path",
    "active_s": 95,
    "visit_count": 1
  }
}
```

`payload` khi Defender bị tắt, xảy ra 52 giây sau lần chép USB ở trên nên điểm cộng dồn chạm trần:

```json
{
  "schema": "dlp.audit_event.v1",
  "stream": "SECURITY",
  "event_id": "0194d2b4-1d70-7e15-a2f8-9b30c6e4d18f",
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
  "seq": 48213,
  "occurred_at": "2027-01-18T03:31:02.000Z",
  "boot_id": "5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95",
  "mono_ms": 19439000,
  "event_type": "system.defender_config_changed",
  "category": "SYSTEM_CHANGE",
  "severity": "CRITICAL",
  "policy_version": 37,
  "rules": [
    {
      "rule_id": "R-SYS-01",
      "version": 1,
      "points_x100": 5000
    },
    {
      "rule_id": "R-USB-01",
      "version": 2,
      "points_x100": 6558
    },
    {
      "rule_id": "R-FILE-01",
      "version": 3,
      "points_x100": 2610
    }
  ],
  "risk_score": 100,
  "incident_id": "0194d2b3-6620-7e4b-a7d1-90c25f1e8b3a",
  "details": {
    "detected_by": "event_log",
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "record_event_id": 5001,
    "object": "defender.realtime_protection",
    "old_value": "on",
    "new_value": "off",
    "actor": {
      "user_id": "0194b0aa-1c22-7d10-8a01-5be0c7712f08",
      "elevated": true,
      "confidence": "event"
    }
  }
}
```

### 6.5. RemoteLockCommand

Trên đường truyền là phong bì đã ký. Chữ ký tính trên `"dlp-command-v1\n" || payload_bytes`. Agent **kiểm chữ ký trên byte gốc trước, parse sau**.

```json
{
  "schema": "dlp.signed_envelope.v1",
  "key_id": "cmd-2027a",
  "alg": "Ed25519",
  "payload_b64": "eyJhY3Rpb24iOiJIQVJEX0lTT0xBVEUiLCJjb21tYW5kX2lkIjoiMDE5NGQyYjUtMGM0ZS03ZDkyLThlNmEtYjgxZjNjMGQ3MjU0IiwiY29tbWFuZF9zZXEiOjEyLCJkZXZpY2VfaWQiOiIwMTk0YzFmMC03YTEwLTdjM2UtOWI1Mi0zZjZkMmE5MGU0MTciLCJleHBpcmVzX2F0IjoiMjAyNy0wMS0yNVQwMzozMjowNS4wMDBaIiwiaW5jaWRlbnRfaWQiOiIwMTk0ZDJiMy02NjIwLTdlNGItYTdkMS05MGMyNWYxZThiM2EiLCJpc3N1ZWRfYXQiOiIyMDI3LTAxLTE4VDAzOjMyOjA1LjAwMFoiLCJsb2NrX2lkIjoiMDE5NGQyYjUtMGM0ZS03YTExLTlkM2YtNmU1MmE3YzhiMTkwIiwib3JpZ2luIjoiYWRtaW4iLCJwYXJhbXMiOnsiY29udGFjdCI6IkhvdGxpbmUgbuG7mWkgYuG7mSAxOTAwIiwiZGVueV9sb2dvbiI6ZmFsc2UsImRpc2Nvbm5lY3Rfc2Vzc2lvbiI6dHJ1ZSwibWVzc2FnZSI6Ik3DoXkgdMOtbmggxJHDoyBi4buLIGtow7NhIGLhu59pIGLhu5kgcGjhuq1uIEFuIG5pbmggdGjDtG5nIHRpbi4ifSwicmVhc29uIjoiU2FvIGNow6lwIGtobyBjb3JlLWJhbmtpbmcgcmEgVVNCIGPDoSBuaMOibiwgY+G6p24gY8O0IGzhuq1wIMSR4buDIMSRaeG7gXUgdHJhIiwicmVxdWVzdGVkX2J5IjoiMDE5NGIwYWEtOWYzMS03YzU1LWIyZTQtMDdkMWE2ZjgzYzI5Iiwic2NoZW1hIjoiZGxwLmNvbW1hbmQudjEifQ==",
  "signature_b64": "r2Twi8Zna8AK7uqS2PE1gg7CSlhS8Sa9p2/s3YLDutqJm6NaLyoAU2KY3F7w2fZTsEQc0/QiMw6rNCQoIa20DQ=="
}
```

`payload_b64` giải mã ra:

```json
{
  "schema": "dlp.command.v1",
  "command_id": "0194d2b5-0c4e-7d92-8e6a-b81f3c0d7254",
  "command_seq": 12,
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "action": "HARD_ISOLATE",
  "lock_id": "0194d2b5-0c4e-7a11-9d3f-6e52a7c8b190",
  "incident_id": "0194d2b3-6620-7e4b-a7d1-90c25f1e8b3a",
  "origin": "admin",
  "requested_by": "0194b0aa-9f31-7c55-b2e4-07d1a6f83c29",
  "reason": "Sao chép kho core-banking ra USB cá nhân, cần cô lập để điều tra",
  "issued_at": "2027-01-18T03:32:05.000Z",
  "expires_at": "2027-01-25T03:32:05.000Z",
  "params": {
    "message": "Máy tính đã bị khóa bởi bộ phận An ninh thông tin.",
    "contact": "Hotline nội bộ 1900",
    "disconnect_session": true,
    "deny_logon": false
  }
}
```

### 6.6. CommandAck

```json
{
  "schema": "dlp.command_ack.v1",
  "command_id": "0194d2b5-0c4e-7d92-8e6a-b81f3c0d7254",
  "command_seq": 12,
  "device_id": "0194c1f0-7a10-7c3e-9b52-3f6d2a90e417",
  "lock_id": "0194d2b5-0c4e-7a11-9d3f-6e52a7c8b190",
  "result": "APPLIED",
  "received_at": "2027-01-18T03:32:05.310Z",
  "applied_at": "2027-01-18T03:32:05.870Z",
  "lock_state": "HARD_ISOLATED",
  "steps": [
    {
      "name": "verify_signature",
      "status": "ok"
    },
    {
      "name": "persist_lock_state",
      "status": "ok"
    },
    {
      "name": "network_isolation",
      "status": "ok",
      "detail": "18 filters, probe blocked"
    },
    {
      "name": "lock_desktop",
      "status": "ok"
    },
    {
      "name": "disconnect_session",
      "status": "ok"
    },
    {
      "name": "deny_logon",
      "status": "skipped"
    }
  ],
  "error": null,
  "audit_seq": 48214
}
```

### 6.7. Test vector

Đưa vào `shared-proto/testvectors/`; Rust và Go phải ra cùng kết quả. Các khóa dưới đây **chỉ để test**, build production phải từ chối chúng.

| Mục | Giá trị |
|---|---|
| Genesis `SECURITY` | `2cfe93609ad3c69824095eb71a9f17c346b5d04daf2f0b0a1cd372e681100bdc` |
| Genesis `WEB` | `cc6ed0e5aa21fd40a5d5a65cbae921133e1efa28a48a7ada84d996055c7c9750` |
| `prev_hash` giả định của seq 48210 | `20578f04f50e5b2fc0393639714bc5e5da9d169b5c355e9e4e806dc5dee9db30` |
| `event_hash` seq 48211 / 48212 | `555bd521c653b5dadac94f6ff265499e6ce8ca4ca9fa764aa38665bda93b8afa` / `84c32bd30c89e17fc0f9eaf1bf27e177a4a795aee64d73defffbe7cac7ffb706` |
| Khóa công khai ký batch (SPKI, base64) | `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC7lbiE8nbmEmxqVybg3Ruy9cNSGg3im5LzodGb2xPMpfc2Telfxlxpxy1XkXE+s0IgZuZWy3qNZm5Yx7hcQ2ZA==` |
| Ed25519 seed (RFC 8032, test 1) | `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` |
| Ed25519 public key | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| SHA-256 của payload lệnh | `89f10d5f667f23e7c452e61a755b4743a2802999ea42ff501640ab4a6e6035cd` |
| `MASTER_RECOVERY_KEY` | `000102…1e1f` (32 byte tăng dần) |
| `K_rec` | `a30e2c6abba12e60464d3e6d052841d27c73f12be76bf4f1463010072eeefe05` |
| Challenge → mã mở khóa | `7K3QM9TX` → `MWH1EVSWME` |

Dạng chuẩn hóa của payload seq 48211, để đối chiếu từng byte:

```text
{"boot_id":"5f0d7c1e-2b44-4a8e-9d13-7c6a1f0e2b95","category":"FILE","details":{"detected_type":"7z","entry_count":412,"extension_mismatch":false,"path":"D:\\Temp\\anh-cuoi-nam.7z","process_name":"7z.exe","protected_repo":"core-banking","sha256":"b9c8c686faa00dcd0a833b8079a28c78f0402f43dd19f56ce42eff5b0a2b9d20","size_bytes":18743296,"source_file_count":387},"device_id":"0194c1f0-7a10-7c3e-9b52-3f6d2a90e417","event_id":"0194d2aa-3e10-7b61-8f20-6a1d94c7e052","event_type":"file.archive_created","incident_id":null,"mono_ms":18787000,"occurred_at":"2027-01-18T03:20:10.000Z","policy_version":37,"risk_score":38,"rules":[{"points_x100":3750,"rule_id":"R-FILE-01","version":3}],"schema":"dlp.audit_event.v1","seq":48211,"severity":"WARNING","stream":"SECURITY","user_id":"0194b0aa-1c22-7d10-8a01-5be0c7712f08"}
```

---

## 7. Lộ trình và tiêu chí nghiệm thu

mTLS và ký lệnh có từ Phase 1–2, không để tới Phase 5, vì Phase 4 đã phát lệnh khóa thật và lệnh đó không được đi qua kênh chưa xác thực. Phase 5 chỉ siết chặt thêm.

### 7.1. Phase 1: Server, DB, hợp đồng

Làm: repo, proto, migration, CA và ghi danh, mTLS, `UploadBatch`, Command Hub, `admin_actions`, `agent-sim`, OIDC, test vector.

- [ ] Go chạy đúng mọi test vector ở 6.7.
- [ ] `agent-sim` 1.000 máy, 5.000 event/giây trong 10 phút, kill `dlp-server` ngẫu nhiên 5 lần: số event trong DB bằng đúng số đã phát, không trùng, không thiếu seq. p95 ACK ≤ 2 giây khi server chạy ổn định.
- [ ] Sửa 1 byte trong `payload_raw` bằng superuser (đã tắt trigger): `dlpctl verify-chain` chỉ ra đúng `device_id`, `stream`, `seq`.
- [ ] Bị từ chối đúng cách: chứng chỉ đã thu hồi, token dùng lại, `device_id` lệch chứng chỉ. Chứng chỉ quá hạn 60 ngày gia hạn được nhưng không gọi được RPC khác.

### 7.2. Phase 2: Agent và thu thập log

Làm: service, helper, guard cơ bản, MSI, spool, toàn bộ watcher mục 4 ở chế độ ghi log, extension, bộ che.

- [ ] Rust chạy đúng mọi test vector.
- [ ] Trên máy ảo: push ra ngoài qua SSH và HTTPS, nén, đổi đuôi, ghi USB, upload bằng Chrome và Edge, `scp` đều có event đúng trong ≤ 10 giây. Push tới `git.congty.vn` và fetch từ GitHub không báo động.
- [ ] **Nhật ký web:** truy cập 20 trang mẫu, server có đủ 20 lượt, không dòng nào chứa query string; trang ngân hàng chỉ có loại trang; trình duyệt không có extension vẫn ghi được host.
- [ ] **Thay đổi hệ thống:** cài và gỡ phần mềm, tạo service, tạo task, thêm admin, tắt Defender, đổi DNS, đổi giờ, xóa event log đều có event kèm giá trị cũ và mới khi nguồn cung cấp. Thay đổi làm trong Safe Mode xuất hiện sau khi khởi động lại.
- [ ] Rút mạng 30 phút, tạo 5.000 event, cắm lại: không mất event, chuỗi hash hợp lệ. Mở file spool bằng `sqlite3` không đọc được.
- [ ] Tìm 30 bí mật giả đã cài trong dòng lệnh, URL, clipboard: không cái nào có trong DB hay spool.
- [ ] Đạt ngân sách tài nguyên ở 4.2, kèm số đo.

### 7.3. Phase 3: Dashboard và Live

Làm: toàn bộ mục 3, trừ thi hành khóa thật (dùng `agent-sim` trả ACK).

- [ ] Đổi cửa sổ trên máy ảo, UI cập nhật p95 ≤ 1,5 giây. Đóng trang, agent rời chế độ live trong ≤ 60 giây.
- [ ] Bảng 1.000 máy cuộn mượt. Tìm chuỗi con trên 10 triệu dòng, khoảng 7 ngày, p95 ≤ 2 giây, kèm `EXPLAIN ANALYZE`.
- [ ] Test Playwright cho đủ trạng thái lệnh khóa ở 3.6, trong đó có `PARTIAL` và máy offline.
- [ ] Ma trận quyền 3.2 được kiểm ở **API**, không chỉ ẩn nút. Mọi lượt xem live, xem web, tìm và xuất log có trong `admin_actions`.
- [ ] Tiêu đề cửa sổ `<img src=x onerror=alert(1)>` hiện dạng chữ.

### 7.4. Phase 4: Rule Engine và khóa máy

Làm: mục 5, trừ `deny_logon`. Chỉ thử trên máy ảo có snapshot.

- [ ] Bảng ví dụ 5.2 chạy thành unit test, đúng điểm.
- [ ] 50 lần khóa online trong lúc đang xả log: p95 ≤ 2 giây từ lúc bấm tới `APPLIED`.
- [ ] Hard Isolation: ping, HTTP, DNS, IPv6 ra ngoài đều chết; luồng tải dở dừng ≤ 2 giây; kênh server sống; còn nguyên sau khởi động lại và sau khi kill agent.
- [ ] Đăng nhập lại, đổi người dùng, Ctrl+Alt+Del không thoát được Lock Desktop.
- [ ] Tắt server, mở bằng mã từ `dlpctl` thành công. Mã cũ, mã của máy khác, lệnh phát lại và lệnh hết hạn đều bị từ chối. Có mạng lại không bị khóa oan.
- [ ] Rút mạng rồi chép mã nguồn ra USB: tự khóa mềm trong ≤ 5 giây.
- [ ] Giả lập luật sai trên 20 máy: cầu dao ngắt đúng ngưỡng.

### 7.5. Phase 5: Chống can thiệp và hardening

Làm: SDDL/DACL, watchdog đầy đủ, token gỡ cài đặt, cập nhật theo vòng, credential provider tile + `deny_logon`, neo WORM, xoay khóa, sao lưu và phục hồi, `RUNBOOK.md`.

- [ ] Dưới Standard User: không dừng, xóa, sửa được service hay file; kill `dlp-session` thì sống lại ≤ 2 giây và có event.
- [ ] Xoay CA và khóa ký lệnh trên fleet giả lập, không máy nào mất kết nối.
- [ ] Bản cập nhật lỗi tự rollback. Bản sai chữ ký bị từ chối.
- [ ] Phục hồi DB từ backup, `verify-chain` khớp kho WORM.
- [ ] Quét phụ thuộc (`cargo audit`, `govulncheck`, `npm audit`) không còn lỗi High chưa xử lý. Fuzz parser archive, bộ che, giao thức pipe, mỗi mục 1 giờ, không crash.

### 7.6. Triển khai thật

10 máy IT trong 2 tuần → 10% ở `observe` trong 2 tuần → 100% ở `observe` → bật `enforce` từng luật theo 5.2 → bật Auto-Lock mềm sau cùng.

### 7.7. Mẫu báo cáo cuối Phase

```
PHASE N: ĐẠT / CHƯA ĐẠT
Tiêu chí: [x] mô tả → lệnh đã chạy, số đo thật
          [ ] mô tả → vì sao chưa đạt
Khác đặc tả: … (hoặc "không")
Rủi ro còn lại: …
Cách tự kiểm: các lệnh copy chạy được
Đang chờ bạn xác nhận "OK Phase N" để sang Phase N+1.
```

### 7.8. Tuân thủ và quyền riêng tư

Phần này là yêu cầu kỹ thuật, không thay cho tư vấn pháp lý.

- **Minh bạch là điều kiện để kích hoạt.** Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15 (hiệu lực 01/01/2026), Điều 25, chỉ cho dùng biện pháp công nghệ quản lý người lao động khi phù hợp pháp luật và người lao động biết rõ. Hệ thống chỉ chuyển máy sang `active` khi `users.notice_ack_at` có giá trị. Nhờ pháp chế rà thêm Nghị định 356/2025/NĐ-CP và nghĩa vụ đánh giá tác động trước khi chạy thật.
- Biểu tượng khay mở trang "Máy này được công ty giám sát": liệt kê đúng những gì được ghi, thời hạn lưu, đầu mối liên hệ.
- Chỉ cài trên máy công ty sở hữu. Không hỗ trợ máy cá nhân.
- Chỉ thu metadata ở mức mục 4 cho phép. Nhật ký web theo `detail_level`, lưu 90 ngày, phải nhập lý do mới xem được.
- Mọi thao tác admin, kể cả **chỉ xem**, đều ghi vào `admin_actions`. Vai trò `auditor` tách khỏi người có quyền khóa. Mỗi tháng gửi báo cáo cho auditor về các admin xem live và nhật ký web nhiều nhất.
- Khi nhân viên nghỉ việc: gỡ liên kết danh tính khỏi `users` sau thời hạn lưu; log chỉ chứa `user_id`.

---

## 8. Nhắc lại trước khi bắt đầu

1. Bắt đầu từ Phase 1. Mỗi lần chỉ làm một Phase, có số đo thật, rồi dừng chờ xác nhận.
2. Không thử khóa hay cô lập mạng trên máy đang phát triển.
3. UI chỉ nói "đã khóa" khi agent đã ACK.
4. Mọi đường khóa đều phải có đường mở khi mất server.
5. Không thu thập nhiều hơn mục 4 cho phép.

Việc đầu tiên: đọc hết tài liệu, liệt kê các tham số ở 0.2 còn để mặc định và mọi điểm bạn thấy mâu thuẫn hoặc thiếu, rồi bắt đầu Phase 1.
