// dlp-demo chạy server thật với IdP giả và một đội máy giả lập, để xem dashboard và chạy test Playwright.
// Mặc định có một chủ và vài người được chủ cho xem; -roles dựng bộ vai trò riêng lẻ như khi chưa có chủ.
// Không dùng cho production: trang đăng nhập giả cho chọn tài khoản nào cũng được.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"log"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/app"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/oidctest"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const fqdn = "dlp.congty.local"

var roles = []oidctest.Account{
	{Subject: "responder", Name: "Lê Quốc Bảo", Role: "Ứng phó", Note: "Xem trực tiếp, điều tra sự cố, khóa và mở khóa máy"},
	{Subject: "policy_admin", Name: "Phạm Gia Huy", Role: "Quản trị chính sách", Note: "Sửa luật, phát hành cấu hình, duyệt máy mới"},
	{Subject: "analyst", Name: "Trần Thu Hà", Role: "Phân tích", Note: "Đọc nhật ký và điều tra sự cố, không khóa được máy"},
	{Subject: "auditor", Name: "Hoàng Lan Anh", Role: "Kiểm toán", Note: "Xem ai đã làm gì trên hệ thống quản lý"},
	{Subject: "viewer", Name: "Vũ Minh Khoa", Role: "Người xem", Note: "Chỉ xem tình trạng máy"},
	{Subject: "responder2", Name: "Đỗ Hải Yến", Role: "Ứng phó thứ hai", Note: "Duyệt khi người khác khóa từ 5 máy trở lên"},
}

// people là lúc hệ thống đã có chủ: mỗi người chỉ vào được từ máy mang mã của mình.
var people = []struct {
	oidctest.Account
	role        string
	departments []string
	machines    []string
}{
	{oidctest.Account{Subject: "chu", Email: "chu@congty.vn", Name: "Nguyễn Minh Quân", Role: "Chủ hệ thống", Note: "Thấy mọi máy, thêm người, thêm máy"}, "owner", nil, []string{"Máy bàn", "Laptop"}},
	{oidctest.Account{Subject: "ha", Email: "ha@congty.vn", Name: "Trần Thu Hà", Role: "Trưởng phòng Backend", Note: "Được chủ cho xem phòng Backend và Mobile"}, "analyst", []string{"Backend", "Mobile"}, []string{"Laptop của Hà"}},
	{oidctest.Account{Subject: "khoa", Email: "khoa@congty.vn", Name: "Vũ Minh Khoa", Role: "Trưởng phòng QA", Note: "Được chủ cho xem phòng QA"}, "viewer", []string{"QA"}, []string{"Máy của Khoa"}},
}

// machine là một máy giả. kind quyết định cách nó trả lời lệnh khóa.
type machine struct {
	host, owner, dept, kind, ip string
	account, make, model        string
	risk                        uint32
	id                          *simagent.Identity
	security, web               *simagent.Spool
}

func main() {
	n := flag.Int("devices", 40, "số máy, tối thiểu 8")
	addr := flag.String("http", "127.0.0.1:8444", "địa chỉ dashboard")
	state := flag.String("state", "", "ghi URL và ID các máy đặc biệt ra file JSON")
	byRole := flag.Bool("roles", false, "chưa có chủ, mỗi vai trò một tài khoản")
	arrive := flag.Duration("arrive", time.Minute, "sau bao lâu thì có thêm một máy mới cài, 0 là không")
	flag.Parse()
	if err := run(max(*n, 8), *addr, *state, *byRole, *arrive); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal("lỗi: ", err)
	}
}

func run(n int, addr, state string, byRole bool, arrive time.Duration) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ownerURL := os.Getenv("DLP_DATABASE_URL")
	if err := store.Migrate(ctx, ownerURL); err != nil {
		return err
	}
	owner, err := store.Open(ctx, ownerURL)
	if err != nil {
		return err
	}
	defer owner.Close()
	u, err := url.Parse(ownerURL)
	if err != nil {
		return err
	}
	u.User = url.UserPassword("dlp_server_test", "x")
	pool, err := store.Open(ctx, u.String())
	if err != nil {
		return err
	}
	defer pool.Close()
	dir, err := os.MkdirTemp("", "dlp-demo-keys")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	pass := []byte("chi-dung-cho-demo")
	if err := keys.Init(dir, pass, "Demo", []string{fqdn, "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now()); err != nil {
		return err
	}
	set, err := keys.Load(dir, pass)
	if err != nil {
		return err
	}
	idp := oidctest.New()
	defer idp.Close()
	q := db.New(owner)
	var boss uuid.UUID // người tạo mã cài
	codes := map[string][]string{}
	if byRole {
		idp.Accounts = roles
		for _, a := range roles {
			id, role := uuid.Must(uuid.NewV7()), a.Subject
			if role == "responder2" {
				role = "responder"
			}
			if err := q.CreateUser(ctx, db.CreateUserParams{ID: id, Kind: "admin", OidcSubject: &a.Subject, DisplayName: a.Name, AdminRole: &role}); err != nil {
				return err
			}
			if role == "policy_admin" {
				boss = id
			}
		}
	} else {
		for _, p := range people {
			idp.Accounts = append(idp.Accounts, p.Account)
			id := uuid.Must(uuid.NewV7())
			if err := q.CreateUser(ctx, db.CreateUserParams{ID: id, Kind: "admin", Email: &p.Email, DisplayName: p.Name, AdminRole: &p.role, ScopeDepartments: p.departments}); err != nil {
				return err
			}
			for _, name := range p.machines {
				_, code, _, err := admin.NewMachine(ctx, q, id, name)
				if err != nil {
					return err
				}
				codes[p.Subject] = append(codes[p.Subject], code)
			}
			if p.role == "owner" {
				boss = id
			}
		}
	}
	agents, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	web, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	base := "https://" + web.Addr().String()
	served := make(chan error, 1)
	go func() {
		served <- app.Run(ctx, app.Config{Pool: pool, Keys: set, Agents: agents, HTTP: web, OIDC: admin.OIDCConfig{
			Issuer: idp.URL, ClientID: "dlp", ClientSecret: "s", RedirectURL: base + "/auth/callback", RequiredAMR: []string{"webauthn"},
		}})
	}()

	target := simagent.Target{Addr: agents.Addr().String(), ServerName: fqdn, Pins: set.Pins}
	fleet, err := enroll(ctx, q, target, n, boss)
	if err != nil {
		return err
	}
	if err := history(ctx, owner, target, fleet); err != nil {
		return err
	}
	// Chỉ để có dòng trên dashboard: máy giả lập không tải bản cài.
	if _, err := owner.Exec(ctx, `INSERT INTO agent_releases (version, manifest, signature, key_id, package, created_by)
		VALUES ('0.3.0', '', '', 'demo', '', $1)`, boss); err != nil {
		return err
	}
	if !byRole {
		if err := install(ctx, q, target, boss, arrive, fleet); err != nil {
			return err
		}
		// Máy đã giao cho một người nhưng người khác đang đăng nhập.
		if _, err := owner.Exec(ctx, `UPDATE devices SET logon_account = 'CONGTY\khach', logon_name = 'Tài khoản khách' WHERE hostname = 'DEV-0118'`); err != nil {
			return err
		}
		// Vài máy đã được chủ đặt tên theo nhân viên.
		if _, err := owner.Exec(ctx, `UPDATE devices d SET label = u.display_name FROM users u WHERE u.id = d.owner_user_id AND d.hostname IN ('DEV-0087', 'DEV-0093', 'DEV-0110')`); err != nil {
			return err
		}
		// Tiêu đề cửa sổ chứa HTML chỉ dùng cho bộ test giao diện.
		for _, m := range fleet {
			if m.kind == "xss" {
				m.kind = "ok"
			}
		}
	}
	for _, m := range fleet {
		if !slices.Contains([]string{"offline", "pending", "lost", "removed"}, m.kind) {
			go live(ctx, target, m)
		}
	}
	info := map[string]any{"url": base, "codes": codes}
	for _, m := range fleet[:9] {
		if info[m.kind] == nil {
			info[m.kind] = map[string]string{"id": m.id.DeviceID, "hostname": m.host}
		}
	}
	raw, _ := json.MarshalIndent(info, "", "  ")
	if state != "" {
		if err := os.WriteFile(state, raw, 0o600); err != nil {
			return err
		}
	}
	fmt.Println("DEMO", string(raw))
	for _, p := range people {
		for i, code := range codes[p.Subject] {
			fmt.Printf("Mở bằng %s (%s): %s/?code=%s\n", p.Name, p.machines[i], base, code)
		}
	}
	return <-served
}

var (
	families = []string{"Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Vũ", "Đặng", "Bùi", "Đỗ", "Ngô"}
	middles  = []string{"Văn", "Thị", "Minh", "Quang", "Thanh", "Hữu", "Ngọc", "Đức"}
	given    = []string{"An", "Bình", "Châu", "Dũng", "Giang", "Hải", "Khánh", "Linh", "Nam", "Phúc", "Quân", "Sơn", "Trang", "Tú", "Việt", "Yến"}
	depts    = []string{"Backend", "Mobile", "Dữ liệu", "QA", "Hạ tầng"}
)

var makes = [][2]string{
	{"Dell Inc.", "Latitude 5440"}, {"Dell Inc.", "OptiPlex 7010"}, {"LENOVO", "ThinkPad T14 Gen 4"}, {"LENOVO", "ThinkCentre M70q"}, {"HP", "HP EliteBook 840 G10"},
	{"ASUSTeK COMPUTER INC.", "ExpertBook B5"}, {"Micro-Star International Co., Ltd.", "Modern 14"}, {"Acer", "TravelMate P4"},
}

var cpus = []struct {
	name    string
	threads uint32
	gpu     string
}{
	{"13th Gen Intel(R) Core(TM) i5-1335U", 12, "Intel(R) Iris(R) Xe Graphics"}, {"13th Gen Intel(R) Core(TM) i7-1365U", 12, "Intel(R) Iris(R) Xe Graphics"},
	{"Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", 16, "Intel(R) UHD Graphics 630"}, {"AMD Ryzen 7 PRO 7840U w/ Radeon 780M Graphics", 16, "AMD Radeon 780M Graphics"},
}

func (m *machine) info() *dlpv1.MachineInfo {
	info := &dlpv1.MachineInfo{Hostname: m.host, Manufacturer: m.make, Model: m.model, LogonAccount: m.account}
	n := int(crc32.ChecksumIEEE([]byte(m.host)))
	cpu := cpus[n%len(cpus)]
	info.Hardware = &dlpv1.Hardware{Cpu: cpu.name, Threads: cpu.threads, RamMb: []uint32{8192, 16384, 16384, 32768}[n/7%4], Gpus: []string{cpu.gpu}, OsName: "Windows 11 Pro 24H2",
		Disks: []*dlpv1.Disk{{Model: []string{"SAMSUNG MZVL2512HCJQ", "KIOXIA KXG8AZNV512G", "WD PC SN740"}[n/3%3], SizeGb: 512}}}
	if n%5 == 0 {
		info.Hardware.Disks = append(info.Hardware.Disks, &dlpv1.Disk{Model: "ST1000DM010", SizeGb: 1000})
	}
	if m.account != "" {
		info.LogonName = m.owner
	}
	return info
}

// install là các máy vừa cài bằng mã của phòng ban, đang chờ chủ xác nhận. Sau arrive thì có thêm một máy nữa.
func install(ctx context.Context, q *db.Queries, target simagent.Target, boss uuid.UUID, arrive time.Duration, fleet []*machine) error {
	add := func(m *machine, serial string) error {
		token := uuid.NewString()
		if err := q.CreateEnrollmentToken(ctx, db.CreateEnrollmentTokenParams{ID: uuid.Must(uuid.NewV7()), TokenSha256: chain.PayloadHash([]byte(token)), MaxUses: 50, RequireApproval: true,
			ExpiresAt: time.Now().AddDate(0, 0, 30), CreatedBy: boss, Department: &m.dept}); err != nil {
			return err
		}
		_, err := target.EnrollMachine(ctx, token, serial, m.info())
		return err
	}
	for _, m := range []*machine{
		{host: "LAPTOP-7Q2M4", owner: "Phan Thị Mai", dept: "Kế toán", account: `CONGTY\mai.pt`, make: "HP", model: "HP ProBook 450 G10"},
		{host: "LAPTOP-K81DX", owner: "Trịnh Quốc Đạt", dept: "Mobile", account: `CONGTY\dat.tq`, make: "LENOVO", model: "ThinkPad E14 Gen 5"},
		{host: "PC-KHO-02", dept: "Hạ tầng", make: "Dell Inc.", model: "OptiPlex 3000"},
	} {
		if err := add(m, "SN-"+m.host); err != nil {
			return err
		}
	}
	// Một máy đang offline vừa cài lại Windows, và một máy khai trùng serial với máy đang chạy.
	for host, kind := range map[string]string{"DESKTOP-CAILAI": "offline", "DESKTOP-TRUNG": "ok"} {
		old := *fleet[slices.IndexFunc(fleet, func(m *machine) bool { return m.kind == kind })]
		serial := "SN-" + old.host
		old.host = host
		if err := add(&old, serial); err != nil {
			return err
		}
	}
	if arrive > 0 {
		time.AfterFunc(arrive, func() {
			if err := add(&machine{host: "LAPTOP-NEW01", owner: "Lý Thanh Hương", dept: "Backend", account: `CONGTY\huong.lt`, make: "ASUSTeK COMPUTER INC.", model: "ExpertBook B5"}, "SN-LAPTOP-NEW01"); err != nil {
				log.Print("máy mới cài: ", err)
			}
		})
	}
	return nil
}

func enroll(ctx context.Context, q *db.Queries, target simagent.Target, n int, boss uuid.UUID) ([]*machine, error) {
	hosts := []struct{ host, kind string }{
		{"DEV-0142", "ok"}, {"DEV-0087", "partial"}, {"DEV-0093", "failed"}, {"DEV-0110", "slow"},
		{"DEV-0210", "offline"}, {"DEV-0118", "xss"}, {"DEV-0225", "pending"}, {"DEV-0156", "lost"},
		{"DEV-0171", "removed"},
	}
	fleet := make([]*machine, n)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range fleet {
		m := &machine{host: fmt.Sprintf("DEV-%04d", 1000+i), kind: "ok", dept: depts[i%len(depts)]}
		if i < len(hosts) {
			m.host, m.kind = hosts[i].host, hosts[i].kind
		}
		m.owner = families[r.IntN(len(families))] + " " + middles[r.IntN(len(middles))] + " " + given[r.IntN(len(given))]
		m.account = fmt.Sprintf(`CONGTY\nv%04d`, i+1)
		m.make, m.model = makes[i%len(makes)][0], makes[i%len(makes)][1]
		m.ip = fmt.Sprintf("10.20.%d.%d", 4+i/250, 2+i%250)
		if i >= len(hosts) && r.IntN(12) == 0 {
			m.risk = uint32(8 + r.IntN(45))
		}
		fleet[i] = m
	}
	fleet[0].owner, fleet[0].risk = "Nguyễn Thị An", 94
	var wg sync.WaitGroup
	errs, slots := make([]error, n), make(chan struct{}, 16)
	for i, m := range fleet {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			errs[i] = func() error {
				user := uuid.Must(uuid.NewV7())
				if err := q.CreateUser(ctx, db.CreateUserParams{ID: user, Kind: "employee", EmployeeCode: &m.account, DisplayName: m.owner, Department: &m.dept}); err != nil {
					return err
				}
				if _, err := q.AckNotice(ctx, user); err != nil {
					return err
				}
				token := uuid.NewString()
				sum := chain.PayloadHash([]byte(token))
				p := db.CreateEnrollmentTokenParams{ID: uuid.Must(uuid.NewV7()), TokenSha256: sum, MaxUses: 1, OwnerUserID: &user, ExpiresAt: time.Now().Add(time.Hour), CreatedBy: boss}
				if m.kind == "pending" {
					p.OwnerUserID, p.RequireApproval = nil, true
				}
				if err := q.CreateEnrollmentToken(ctx, p); err != nil {
					return err
				}
				id, err := target.EnrollMachine(ctx, token, "SN-"+m.host, m.info())
				if err != nil {
					return err
				}
				m.id, m.security, m.web = id, simagent.NewSpool(id, chain.StreamSecurity), simagent.NewSpool(id, chain.StreamWeb)
				return nil
			}()
		})
	}
	wg.Wait()
	return fleet, errors.Join(errs...)
}

// flush gửi hết spool của một máy, mỗi lô tối đa size event.
func flush(ctx context.Context, target simagent.Target, m *machine, size int) error {
	conn, err := target.Dial(m.id)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, s := range []*simagent.Spool{m.security, m.web} {
		for {
			b, err := s.Batch(size)
			if err != nil {
				return err
			}
			if b == nil {
				break
			}
			ack, err := dlpv1.NewAuditClient(conn).UploadBatch(ctx, b)
			if err != nil {
				return err
			}
			if err := s.Ack(ack.AckedThroughSeq); err != nil {
				return err
			}
		}
	}
	return nil
}

// history tạo log 24 giờ qua. Server luôn đóng dấu giờ nhận là lúc này nên phần này sửa lại bằng tài khoản chủ
// sở hữu bảng, việc mà server thật không làm được. Mỗi event một lô, vì các event cùng lô phải chung giờ nhận thì
// mới kiểm được chuỗi hash.
func history(ctx context.Context, owner *pgxpool.Pool, target simagent.Target, fleet []*machine) error {
	now := time.Now()
	var wg sync.WaitGroup
	errs := make([]error, len(fleet))
	slots := make(chan struct{}, 8)
	month := time.Date(now.UTC().Year(), now.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	for i, m := range fleet {
		if m.kind == "pending" || i > 40 {
			continue
		}
		r := rand.New(rand.NewPCG(uint64(i), 7))
		until := 1
		if m.kind == "offline" || m.kind == "removed" {
			until = 3
		}
		for h := 23; h >= until; h-- {
			at := now.Add(-time.Duration(h)*time.Hour + time.Duration(r.IntN(40))*time.Minute)
			if at.Before(month) {
				continue
			}
			clock := func() time.Time { at = at.Add(time.Duration(5+r.IntN(40)) * time.Second); return at }
			m.security.Clock, m.web.Clock = clock, clock
			if hour := at.Hour(); hour < 7 || hour > 20 {
				if r.IntN(4) > 0 {
					continue
				}
			}
			for range 1 + r.IntN(4) {
				if err := m.security.AddEvent(routine(r)); err != nil {
					return err
				}
				if err := m.web.AddEvent(visit(r)); err != nil {
					return err
				}
			}
		}
		if m.kind == "offline" {
			m.security.Clock = func() time.Time { return now.Add(-2 * time.Hour) }
			if err := m.security.Add("system.power", "SYSTEM_CHANGE", "INFO", 0, map[string]any{"group": "os", "object": "power", "new_value": "shutdown"}); err != nil {
				return err
			}
		}
		if m.kind == "removed" {
			m.security.Clock = func() time.Time { return now.Add(-2 * time.Hour) }
			if err := m.security.Add("agent.uninstalled", "AGENT", "INFO", 0, map[string]any{}); err != nil {
				return err
			}
		}
		if i == 0 {
			if err := leak(m, now.Add(-35*time.Minute)); err != nil {
				return err
			}
		}
		m.security.Clock, m.web.Clock = nil, nil
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			errs[i] = flush(ctx, target, m, 1)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	_, err := owner.Exec(ctx, `
		ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only;
		UPDATE audit_logs a SET received_at = a.occurred_at + interval '3 seconds' WHERE occurred_at < now() - interval '1 minute';
		ALTER TABLE audit_logs ENABLE TRIGGER audit_logs_append_only;
		UPDATE incidents i SET opened_at = (SELECT max(received_at) FROM audit_logs a WHERE a.incident_id = i.id);
		UPDATE devices SET last_seen_at = now() - interval '2 hours', internal_ip = '10.20.7.3' WHERE hostname = 'DEV-0210';
		UPDATE devices SET last_seen_at = now() - interval '2 hours', internal_ip = '10.20.7.4' WHERE hostname = 'DEV-0171';
		UPDATE devices SET last_seen_at = now() - interval '4 minutes', internal_ip = '10.20.4.9' WHERE hostname = 'DEV-0156';
		ANALYZE`)
	return err
}

func pick[T any](r *rand.Rand, v ...T) T { return v[r.IntN(len(v))] }

func routine(r *rand.Rand) simagent.Event {
	file := pick(r, "payment_service.rs", "router.go", "LoginScreen.kt", "etl_daily.py", "schema.sql")
	return pick(r,
		simagent.Event{Type: "git.push", Category: "GIT", Severity: "INFO", Details: map[string]any{"process_name": "git.exe", "repo": pick(r, "core-banking", "mobile-app", "data-pipeline"), "destination": "https://github.com/cong-ty/core-banking.git", "destination_host": "github.com", "destination_allowed": true}},
		simagent.Event{Type: "file.archive_created", Category: "FILE", Severity: "INFO", Details: map[string]any{"process_name": "7z.exe", "path": `D:\work\ban-giao-qa.zip`, "source_file_count": 12, "entry_count": 30, "size_bytes": 4_812_331}},
		simagent.Event{Type: "process.foreground", Category: "PROCESS", Severity: "INFO", Details: map[string]any{"process_name": "Code.exe", "publisher": "Microsoft Corporation", "window_title": file + " - Visual Studio Code", "title_redacted": false}},
		simagent.Event{Type: "usb.connected", Category: "USB", Severity: "INFO", Details: map[string]any{"volume": "E:", "vendor_id": "0781", "product_id": "5581", "serial": "4C530001230512118392"}},
		simagent.Event{Type: "clipboard.copied", Category: "CLIPBOARD", Severity: "INFO", Details: map[string]any{"process_name": "Code.exe", "content_class": "source_code", "line_count": 20 + r.IntN(180)}},
		simagent.Event{Type: "web.upload", Category: "WEB_UPLOAD", Severity: "INFO", Details: map[string]any{"browser": "chrome", "destination_host": "drive.google.com", "destination_allowed": false, "file_count": 1, "source_file_count": 0, "size_bytes": 220_113, "method": "input"}},
		change(r), change(r),
	)
}

func change(r *rand.Rand) simagent.Event {
	return pick(r,
		simagent.Event{Type: "system.software_changed", Category: "SYSTEM_CHANGE", Severity: "INFO", Details: map[string]any{"group": "software", "object": "Postman", "old_value": "11.2.0", "new_value": "11.3.1", "detected_by": "event_log", "actor": map[string]any{"name": `CONGTY\an.nt`, "confidence": "event"}}},
		simagent.Event{Type: "system.service_changed", Category: "SYSTEM_CHANGE", Severity: "INFO", Details: map[string]any{"group": "service", "object": "AnyDesk", "old_value": nil, "new_value": `C:\Program Files\AnyDesk\AnyDesk.exe --service`, "detected_by": "event_log", "actor": map[string]any{"name": `CONGTY\an.nt`, "confidence": "event"}}},
		simagent.Event{Type: "system.defender_config_changed", Category: "SYSTEM_CHANGE", Severity: "INFO", Details: map[string]any{"group": "defender", "object": "defender.exclusion", "old_value": nil, "new_value": `D:\build`, "detected_by": "snapshot_diff", "actor": map[string]any{"confidence": "unknown"}}},
		simagent.Event{Type: "system.network_changed", Category: "SYSTEM_CHANGE", Severity: "INFO", Details: map[string]any{"group": "network", "object": "dns", "old_value": "10.0.0.2", "new_value": "1.1.1.1", "detected_by": "registry", "actor": map[string]any{"name": `CONGTY\an.nt`, "confidence": "inferred"}}},
	)
}

func visit(r *rand.Rand) simagent.Event {
	d := pick(r,
		map[string]any{"host": "github.com", "path": "/cong-ty/core-banking/pulls", "title": "Pull requests · core-banking", "site_category": "code_hosting"},
		map[string]any{"host": "stackoverflow.com", "path": "/questions/tagged/rust", "title": "Newest 'rust' Questions", "site_category": "dev_reference"},
		map[string]any{"host": "chatgpt.com", "path": "/", "title": "ChatGPT", "site_category": "ai_public"},
		map[string]any{"host": "vnexpress.net", "path": "/kinh-doanh", "title": "Kinh doanh - VnExpress", "site_category": "news"},
		map[string]any{"host": "drive.google.com", "path": "/drive/my-drive", "title": "Drive của tôi", "site_category": "cloud_personal"},
		map[string]any{"site_category": "banking"},
	)
	d["browser"], d["source"], d["visit_count"], d["active_s"] = pick(r, "chrome", "edge"), "extension", 1+r.IntN(6), 10+r.IntN(400)
	return simagent.Event{Type: "web.visit", Category: "WEB_ACCESS", Severity: "INFO", Details: d}
}

// leak là ví dụ trong đặc tả 6.3: nén kho rồi 10 phút sau chép ra USB.
func leak(m *machine, at time.Time) error {
	m.security.Clock = func() time.Time { return at }
	if err := m.security.AddEvent(simagent.Event{Type: "file.archive_created", Category: "FILE", Severity: "WARNING", Risk: 38,
		Rules:   []map[string]any{{"rule_id": "R-FILE-01", "version": 3, "points_x100": 3750}},
		Details: map[string]any{"process_name": "7z.exe", "path": `D:\Temp\anh-cuoi-nam.7z`, "detected_type": "7z", "entry_count": 412, "source_file_count": 387, "protected_repo": "core-banking", "size_bytes": 18_743_296, "sha256": "b9c8c686faa00dcd0a833b8079a28c78f0402f43dd19f56ce42eff5b0a2b9d20"}}); err != nil {
		return err
	}
	at = at.Add(10 * time.Minute)
	id := uuid.Must(uuid.NewV7())
	return m.security.AddEvent(simagent.Event{Type: "usb.file_written", Category: "USB", Severity: "CRITICAL", Risk: 94, Incident: &id,
		Rules:   []map[string]any{{"rule_id": "R-USB-01", "version": 2, "points_x100": 6750}, {"rule_id": "R-FILE-01", "version": 3, "points_x100": 2687}},
		Details: map[string]any{"process_name": "explorer.exe", "volume": "E:", "usb": map[string]any{"vendor_id": "0781", "product_id": "5581", "serial": "4C530001230512118392"}, "file_name": "anh-cuoi-nam.7z", "size_bytes": 18_743_296, "matched_archive_seq": 48211, "blocked": false}})
}

func live(ctx context.Context, target simagent.Target, m *machine) {
	conn, err := target.Dial(m.id)
	if err != nil {
		log.Print(err)
		return
	}
	defer conn.Close()
	step := func(name, status, detail string) *dlpv1.CommandStep {
		return &dlpv1.CommandStep{Name: name, Status: status, Detail: detail}
	}
	locker := &simagent.Locker{ID: m.id, Outcome: func(c *simagent.Command) (dlpv1.CommandResult, []*dlpv1.CommandStep, time.Duration) {
		ok := []*dlpv1.CommandStep{step("persist_lock_state", "ok", ""), step("network_isolation", "ok", ""), step("lock_desktop", "ok", "")}
		switch {
		case c.Action == "UNLOCK":
		case m.kind == "partial":
			ok[2] = step("lock_desktop", "error", "dlp-session không phản hồi trong 500 ms")
			return dlpv1.CommandResult_COMMAND_RESULT_PARTIAL, ok, 300 * time.Millisecond
		case m.kind == "failed":
			return dlpv1.CommandResult_COMMAND_RESULT_FAILED, []*dlpv1.CommandStep{step("persist_lock_state", "error", "Không ghi được trạng thái khóa xuống đĩa")}, 300 * time.Millisecond
		case m.kind == "slow":
			return dlpv1.CommandResult_COMMAND_RESULT_APPLIED, ok, 14 * time.Second
		}
		return dlpv1.CommandResult_COMMAND_RESULT_APPLIED, ok, 700 * time.Millisecond
	}}
	windows := [][3]string{
		{"Code.exe", "Microsoft Corporation", "payment_service.rs - core-banking - Visual Studio Code"},
		{"chrome.exe", "Google LLC", ""}, {"WindowsTerminal.exe", "Microsoft Corporation", "cargo test"}, {"slack.exe", "Slack Technologies, LLC", "[đã ẩn]"},
	}
	var mu sync.Mutex
	now, since := rand.IntN(len(windows)), time.Now()
	changed := make(chan struct{}, 1)
	beater := &simagent.Beater{Every: 15 * time.Second, IP: m.ip, Risk: m.risk, Changed: changed, Live: func() *dlpv1.LiveActivity {
		mu.Lock()
		defer mu.Unlock()
		w := windows[now]
		if m.kind == "xss" {
			w = [3]string{"evil.exe", "", "<img src=x onerror=alert(1)>"}
		}
		return &dlpv1.LiveActivity{SessionState: "active", IdleS: uint32(rand.IntN(5)),
			Foreground: &dlpv1.ForegroundApp{ProcessName: w[0], Publisher: w[1], WindowTitle: w[2], TitleRedacted: w[2] == "" || w[2] == "[đã ẩn]", FocusedSince: timestamppb.New(since)},
			TopProcesses: []*dlpv1.ProcessSample{
				{ProcessName: "cargo.exe", Pid: 11820, CpuPermille: uint32(300 + rand.IntN(200)), RssMb: 318}, {ProcessName: "Code.exe", Pid: 9124, CpuPermille: uint32(40 + rand.IntN(60)), RssMb: 702},
				{ProcessName: "chrome.exe", Pid: 7740, CpuPermille: uint32(10 + rand.IntN(50)), RssMb: 1210}, {ProcessName: "MsMpEng.exe", Pid: 4120, CpuPermille: uint32(rand.IntN(30)), RssMb: 240},
				{ProcessName: "dlp-agentd.exe", Pid: 3321, CpuPermille: uint32(rand.IntN(6)), RssMb: 34},
			}}
	}}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(4+rand.IntN(6)) * time.Second):
			}
			mu.Lock()
			now, since = (now+1+rand.IntN(len(windows)-1))%len(windows), time.Now()
			mu.Unlock()
			select {
			case changed <- struct{}{}:
			default:
			}
			if rand.IntN(3) == 0 {
				if m.security.AddEvent(routine(rand.New(rand.NewPCG(rand.Uint64(), 1)))) == nil {
					flush(ctx, target, m, 500)
				}
			}
		}
	}()
	go func() {
		for ctx.Err() == nil {
			locker.Serve(ctx, conn, nil)
			time.Sleep(time.Second)
		}
	}()
	time.Sleep(time.Duration(rand.IntN(2000)) * time.Millisecond)
	for ctx.Err() == nil {
		beater.Serve(ctx, conn)
		time.Sleep(time.Second)
	}
}
