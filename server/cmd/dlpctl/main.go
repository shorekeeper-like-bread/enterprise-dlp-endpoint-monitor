// dlpctl là công cụ dòng lệnh cho người vận hành server.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/adminlog"
	"congty.vn/dlp/server/internal/anchor"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/release"
	"congty.vn/dlp/server/internal/retention"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/trust"
	"congty.vn/dlp/server/internal/verify"
	"congty.vn/dlp/server/internal/worm"
)

const usage = `Cách dùng: dlpctl <lệnh> [tham số]

  init-keys        Tạo CA, chứng chỉ server, khóa ký lệnh và khóa khôi phục gốc
  issue-server     Cấp lại chứng chỉ server
  migrate          Tạo hoặc nâng cấp database (cần tài khoản chủ sở hữu)
  admin-add        Tạo tài khoản chủ hệ thống (-role owner -email ...), in mã kích hoạt máy tính của chủ
  owner-machine    Cấp mã kích hoạt máy tính mới cho chủ, dùng khi mất hoặc đổi máy
  employee-add     Thêm nhân viên
  enroll-token     Tạo token ghi danh
  approve-pending  Duyệt mọi máy đang chờ cho một nhân viên
  verify-chain     Kiểm toàn bộ chuỗi hash, đối chiếu kho WORM nếu có cấu hình
  anchor           Neo log ra kho WORM ngay
  backup           Sao lưu database ra DLP_BACKUP_DIR ngay, ngoài lịch hằng ngày của server
  open-backup      Giải mã một bản sao lưu thành file cho pg_restore, không cần database
  after-restore    Khai báo DB vừa khôi phục từ bản sao lưu (cần tài khoản chủ sở hữu)
  purge-expired    Xóa log hết hạn lưu (cần tài khoản chủ sở hữu)
  key-status       Còn bao nhiêu máy phụ thuộc CA hoặc khóa ký cũ
  rotate-keys      Đưa CA hoặc khóa ký dự phòng vào dùng, tạo khóa dự phòng mới
  retire-keys      Bỏ hẳn CA và khóa ký vừa thay
  recovery-code    Cấp mã mở khóa offline, không cần database
  uninstall-token  Cấp token gỡ agent khỏi một máy, hạn 1 giờ, không cần database
  sign-release     Ký file .msi bằng khóa phát hành; chạy trên máy giữ OFFLINE-release.key
  publish-release  Đưa bản cài đã ký lên server cho một phần số máy
  rollout-release  Đổi tỷ lệ máy nhận một bản cài

Biến môi trường: DLP_DATABASE_URL, DLP_KEY_DIR, DLP_KEY_PASSPHRASE, DLP_WORM_URL, DLP_WORM_ACCESS_KEY,
DLP_WORM_SECRET_KEY, DLP_WORM_RETENTION_DAYS, DLP_BACKUP_DIR, DLP_PG_DUMP.
Thêm -h sau mỗi lệnh để xem tham số.
`

var errProblems = errors.New("phát hiện log bị can thiệp")

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "lỗi:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	dir, pass := os.Getenv("DLP_KEY_DIR"), []byte(os.Getenv("DLP_KEY_PASSPHRASE"))
	switch name {
	case "init-keys", "issue-server":
		company := fs.String("name", "CongTy DLP", "tên hiển thị của CA")
		hosts := fs.String("hosts", "dlp.congty.local", "tên miền và IP của server, cách nhau bằng dấu phẩy")
		fs.Parse(args)
		var dns []string
		var ips []net.IP
		for _, h := range strings.Split(*hosts, ",") {
			if ip := net.ParseIP(h); ip != nil {
				ips = append(ips, ip)
			} else {
				dns = append(dns, h)
			}
		}
		if dir == "" || len(dns) == 0 {
			return errors.New("cần DLP_KEY_DIR và ít nhất một tên miền")
		}
		if name == "issue-server" {
			return keys.IssueServer(dir, pass, dns, ips)
		}
		if err := keys.Init(dir, pass, *company, dns, ips, time.Now()); err != nil {
			return err
		}
		set, err := keys.Load(dir, pass)
		if err != nil {
			return err
		}
		pins := make([]string, len(set.Pins))
		for i, p := range set.Pins {
			pins[i] = hex.EncodeToString(p)
		}
		fmt.Println("Đã tạo khóa trong", dir)
		fmt.Println("CA_PINS=" + strings.Join(pins, ","))
		pub, err := keys.ReleaseKey(dir)
		if err != nil {
			return err
		}
		fmt.Println("RELEASE_KEY=" + hex.EncodeToString(pub))
		fmt.Println("Việc cần làm ngay: chuyển các file OFFLINE-*.key ra thiết bị cất trong két, rồi xóa khỏi server.")
		fmt.Println("Sao lưu master-recovery.key và mật khẩu ở nơi niêm phong: mất nó là mất đường mở khóa offline.")
		return nil
	case "migrate":
		fs.Parse(args)
		return store.Migrate(ctx, os.Getenv("DLP_DATABASE_URL"))
	case "recovery-code":
		device := fs.String("device", "", "device_id")
		challenge := fs.String("challenge", "", "mã thử thách trên màn hình khóa")
		fs.Parse(args)
		id, err := uuid.Parse(*device)
		if err != nil {
			return errors.New("-device phải là UUID")
		}
		c, err := chain.NormalizeChallenge(*challenge)
		if err != nil {
			return err
		}
		master, err := keys.ReadMaster(dir, pass)
		if err != nil {
			return err
		}
		k, err := chain.RecoveryKey(master, id.String())
		if err != nil {
			return err
		}
		fmt.Println(chain.UnlockCode(k, id.String(), c))
		return nil
	}

	switch name {
	case "uninstall-token":
		device := fs.String("device", "", "device_id")
		fs.Parse(args)
		id, err := uuid.Parse(*device)
		if err != nil {
			return errors.New("-device phải là UUID")
		}
		_, _, set, err := loadKeys()
		if err != nil {
			return err
		}
		token, until, err := release.UninstallToken(set.Command, id, time.Now().Add(release.UninstallTTL))
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Dùng được tới", until.Local().Format("15:04 02/01/2006")+". Lệnh gỡ: msiexec /x dlp-agent.msi /qn UNINSTALL_TOKEN=<token>")
		fmt.Println(token)
		return nil
	case "backup":
		fs.Parse(args)
		master, err := keys.ReadMaster(dir, pass)
		if err != nil {
			return err
		}
		c, err := backup.FromEnv(os.Getenv("DLP_DATABASE_URL"), master)
		if err != nil {
			return err
		}
		if c == nil {
			return errors.New("cần DLP_BACKUP_DIR")
		}
		path, err := c.Run(ctx)
		if path != "" {
			fmt.Println(path)
		}
		return err
	case "open-backup":
		file := fs.String("file", "", "file .dlpbak")
		out := fs.String("out", "", "file kết quả cho pg_restore; chứa dữ liệu cá nhân chưa mã hóa, xóa ngay sau khi dùng")
		fs.Parse(args)
		master, err := keys.ReadMaster(dir, pass)
		if err != nil {
			return err
		}
		return openBackup(master, *file, *out)
	case "sign-release":
		key := fs.String("key", "", "đường dẫn OFFLINE-release.key")
		file := fs.String("msi", "", "file cài đặt")
		version := fs.String("version", "", "phiên bản trong file cài đặt, dạng 1.2.3")
		fs.Parse(args)
		k, err := keyfile.ReadSigner(*key, pass)
		if err != nil {
			return err
		}
		pkg, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		signed, err := release.Sign(k, *version, pkg)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(signed)
		if err != nil {
			return err
		}
		fmt.Println("Đã ký, chữ ký ở", *file+".json")
		return os.WriteFile(*file+".json", raw, 0o644)
	}

	command, ok := map[string]func(context.Context, *pgxpool.Pool, *flag.FlagSet, []string) error{
		"admin-add": adminAdd, "owner-machine": ownerMachine, "employee-add": employeeAdd, "enroll-token": enrollToken, "approve-pending": approvePending, "verify-chain": verifyChain,
		"anchor": anchorNow, "after-restore": afterRestore, "purge-expired": purgeExpired, "key-status": keyStatus, "rotate-keys": rotateKeys, "retire-keys": retireKeys,
		"publish-release": publishRelease, "rollout-release": rolloutRelease,
	}[name]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		return fmt.Errorf("không có lệnh %q", name)
	}
	pool, err := store.Open(ctx, os.Getenv("DLP_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	return command(ctx, pool, fs, args)
}

func openBackup(master []byte, file, out string) (err error) {
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = errors.Join(backup.Open(master, in, f), f.Close()); err != nil {
		os.Remove(out)
	}
	return err
}

func record(ctx context.Context, q *db.Queries, actor uuid.UUID, action, targetType, targetID string) error {
	return adminlog.Record(ctx, q, adminlog.Action{
		ActorID: actor, Name: action, TargetType: targetType, TargetID: targetID, Reason: "Thao tác qua dlpctl",
		SourceIP: netip.IPv6Loopback(),
	})
}

func adminAdd(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	subject := fs.String("subject", "", "giá trị sub trong ID token OIDC")
	name := fs.String("name", "", "tên hiển thị")
	role := fs.String("role", "viewer", "owner, hoặc khi hệ thống không có chủ: viewer, analyst, responder, policy_admin, auditor")
	email := fs.String("email", "", "email đăng nhập, thay cho -subject")
	site := siteFlag(fs)
	fs.Parse(args)
	if *subject == "" {
		subject = nil
	}
	if *email == "" {
		email = nil
	}
	code, expires := "", time.Time{}
	id := uuid.Must(uuid.NewV7())
	err := store.Tx(ctx, pool, func(q *db.Queries) error {
		managed, err := q.HasOwner(ctx)
		if err != nil {
			return err
		}
		if managed {
			return errors.New("hệ thống đã có chủ; chủ thêm người ở trang Quyền truy cập trên web")
		}
		if err := q.CreateUser(ctx, db.CreateUserParams{ID: id, Kind: "admin", OidcSubject: subject, Email: email, DisplayName: *name, AdminRole: role}); err != nil {
			return err
		}
		if *role == "owner" {
			if _, code, expires, err = admin.NewMachine(ctx, q, id, "Máy đầu tiên của chủ"); err != nil {
				return err
			}
		}
		return record(ctx, q, id, "admin.create", "user", id.String())
	})
	if err == nil {
		fmt.Println(id)
		if code != "" {
			printCode(*site, code, expires)
		}
	}
	return err
}

func siteFlag(fs *flag.FlagSet) *string {
	return fs.String("url", os.Getenv("DLP_PUBLIC_URL"), "địa chỉ dashboard, mặc định lấy từ DLP_PUBLIC_URL")
}

func printCode(site, code string, expires time.Time) {
	fmt.Fprintln(os.Stderr, "Mở địa chỉ sau trên máy tính của chủ, dùng một lần, trước", expires.Local().Format("15:04 02/01/2006")+":")
	fmt.Println(strings.TrimSuffix(site, "/") + "/?code=" + code)
}

func ownerMachine(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	name := fs.String("name", "Máy của chủ", "tên máy tính")
	site := siteFlag(fs)
	fs.Parse(args)
	var code string
	var expires time.Time
	err := store.Tx(ctx, pool, func(q *db.Queries) error {
		accounts, err := q.ListAccounts(ctx)
		if err != nil {
			return err
		}
		if len(accounts) == 0 || accounts[0].AdminRole == nil || *accounts[0].AdminRole != "owner" { // chủ luôn đứng đầu
			return errors.New("hệ thống chưa có chủ; tạo bằng admin-add -role owner")
		}
		id, c, until, err := admin.NewMachine(ctx, q, accounts[0].ID, *name)
		if err != nil {
			return err
		}
		code, expires = c, until
		return record(ctx, q, accounts[0].ID, "access.machine_add", "console_machine", id.String())
	})
	if err == nil {
		printCode(*site, code, expires)
	}
	return err
}

func actorFlag(fs *flag.FlagSet) func() (uuid.UUID, error) {
	actor := fs.String("actor", "", "user_id của quản trị viên chịu trách nhiệm (in ra bởi admin-add)")
	return func() (uuid.UUID, error) {
		id, err := uuid.Parse(*actor)
		if err != nil {
			return id, errors.New("-actor phải là user_id của quản trị viên")
		}
		return id, nil
	}
}

func employeeAdd(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	code := fs.String("code", "", "mã nhân viên")
	name := fs.String("name", "", "tên hiển thị")
	acked := fs.Bool("notice-acked", false, "nhân viên đã ký nhận thông báo giám sát")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	id := uuid.Must(uuid.NewV7())
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := q.CreateUser(ctx, db.CreateUserParams{ID: id, Kind: "employee", EmployeeCode: code, DisplayName: *name}); err != nil {
			return err
		}
		if err := record(ctx, q, who, "employee.create", "user", id.String()); err != nil || !*acked {
			return err
		}
		if _, err := q.AckNotice(ctx, id); err != nil {
			return err
		}
		return record(ctx, q, who, "employee.notice_ack", "user", id.String())
	})
	if err == nil {
		fmt.Println(id)
	}
	return err
}

func enrollToken(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	uses := fs.Int("uses", 1, "số máy dùng được; trên 1 thì mọi máy phải chờ duyệt")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	token, id := base64.RawURLEncoding.EncodeToString(raw), uuid.Must(uuid.NewV7())
	hash := sha256.Sum256([]byte(token))
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := q.CreateEnrollmentToken(ctx, db.CreateEnrollmentTokenParams{
			ID: id, TokenSha256: hash[:], MaxUses: int32(*uses), RequireApproval: *uses > 1, ExpiresAt: time.Now().Add(24 * time.Hour), CreatedBy: who,
		}); err != nil {
			return err
		}
		return record(ctx, q, who, "enrollment_token.create", "enrollment_token", id.String())
	})
	if err == nil {
		fmt.Println(token)
	}
	return err
}

func approvePending(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	owner := fs.String("owner", "", "user_id của nhân viên")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	ownerID, err := uuid.Parse(*owner)
	if err != nil {
		return errors.New("-owner phải là user_id")
	}
	count := 0
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		acked, err := q.HasAckedNotice(ctx, ownerID)
		if err != nil {
			return err
		}
		if !acked {
			return errors.New("nhân viên chưa xác nhận thông báo giám sát")
		}
		after := uuid.Nil
		for {
			devices, err := q.ListDevices(ctx, db.ListDevicesParams{AfterID: after, MaxRows: 500})
			if err != nil || len(devices) == 0 {
				return err
			}
			for _, d := range devices {
				after = d.ID
				if d.EnrollState != "pending" {
					continue
				}
				// Thay một máy đã có thì phải có người xem từng máy.
				if old, err := q.ListReplaced(ctx, d.ID); err != nil {
					return err
				} else if len(old) > 0 {
					fmt.Fprintf(os.Stderr, "bỏ qua %s: trùng serial với %s, xác nhận trên trang Máy và nhân viên\n", d.Hostname, old[0].Hostname)
					continue
				}
				if _, err := q.ApproveDevice(ctx, db.ApproveDeviceParams{ID: d.ID, OwnerUserID: ownerID}); err != nil {
					return err
				}
				if err := record(ctx, q, who, "device.approve", "device", d.ID.String()); err != nil {
					return err
				}
				count++
			}
		}
	})
	if err == nil {
		fmt.Println(count)
	}
	return err
}

func verifyChain(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	days := fs.Int("worm-days", 0, "chỉ đối chiếu các lần neo trong số ngày gần đây; 0 là tất cả")
	fs.Parse(args)
	archive, err := worm.FromEnv(ctx)
	if err != nil {
		return err
	}
	var report struct {
		verify.Report
		Worm *anchor.Report `json:"worm"`
	}
	if report.Report, err = verify.All(ctx, pool, verify.Workers); err != nil {
		return err
	}
	bad := len(report.Problems)
	if archive != nil {
		var since time.Time
		if *days > 0 {
			since = time.Now().AddDate(0, 0, -*days)
		}
		w, err := anchor.Verify(ctx, db.New(pool), archive, since)
		if err != nil {
			return err
		}
		report.Worm = &w
		bad += len(w.Problems)
	} else {
		fmt.Fprintln(os.Stderr, "chưa cấu hình DLP_WORM_URL: không phát hiện được phần đuôi bị xóa hay nhật ký quản trị bị viết lại")
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err := out.Encode(report); err != nil {
		return err
	}
	if bad > 0 {
		return errProblems
	}
	return nil
}

func anchorNow(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	fs.Parse(args)
	archive, err := worm.FromEnv(ctx)
	if err != nil {
		return err
	}
	if archive == nil {
		return errors.New("cần DLP_WORM_URL")
	}
	return anchor.Run(ctx, pool, archive)
}

// afterRestore chạy một lần, sau khi khôi phục DB và trước khi bật lại server.
func afterRestore(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	why := fs.String("reason", "", "vì sao phải khôi phục, từ bản sao lưu nào")
	days := fs.Int("days", 30, "số ngày chấp nhận máy trạm nối tiếp sau đoạn log bị mất")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	if len([]rune(strings.TrimSpace(*why))) < 10 || *days < 1 || *days > 180 {
		return errors.New("-reason cần ít nhất 10 ký tự, -days từ 1 tới 180")
	}
	archive, err := worm.FromEnv(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	r := anchor.Restore{ID: uuid.Must(uuid.NewV7()), RestoredAt: now, AcceptUntil: now.AddDate(0, 0, *days), ActorID: who, Reason: strings.TrimSpace(*why)}
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := anchor.DeclareRestore(ctx, q, archive, r); err != nil {
			return err
		}
		return record(ctx, q, who, "database.restore", "restore", r.ID.String())
	})
	if err == nil {
		fmt.Println("Đã khai báo. Việc còn lại: thu hồi lại các máy đã thu hồi sau bản sao lưu, phát hành lại policy, chạy verify-chain.")
	}
	return err
}

func loadKeys() (string, []byte, *keys.Set, error) {
	dir, pass := os.Getenv("DLP_KEY_DIR"), []byte(os.Getenv("DLP_KEY_PASSPHRASE"))
	set, err := keys.Load(dir, pass)
	return dir, pass, set, err
}

func keyStatus(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	fs.Parse(args)
	_, _, set, err := loadKeys()
	if err != nil {
		return err
	}
	lag, err := trust.Lag(ctx, db.New(pool), set)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"devices": lag.Devices, "old_trust": lag.OldTrust, "old_certificate": lag.OldCertificate, "old_policy": lag.OldPolicy,
		"old_commands": lag.OldCommands, "rotation_in_progress": set.Rotated(), "signing_key": set.Command.KeyID(),
		"ca_expires": set.CA.Cert.NotAfter.Format(time.DateOnly),
	})
}

func rotateKeys(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	what := fs.String("what", "", "ca hoặc signing")
	out := fs.String("out", "", "thư mục khóa mới sẽ được tạo; thư mục cũ giữ nguyên để quay lại được")
	force := fs.Bool("force", false, "xoay cả khi còn máy chưa biết khóa dự phòng; các máy đó sẽ phải ghi danh lại")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	if *out == "" {
		return errors.New("cần -out")
	}
	dir, pass, set, err := loadKeys()
	if err != nil {
		return err
	}
	q := db.New(pool)
	lag, err := trust.Lag(ctx, q, set)
	if err != nil {
		return err
	}
	if lag.OldTrust > 0 && !*force {
		return fmt.Errorf("còn %d máy chưa nhận khóa dự phòng hiện tại; chờ các máy đó lên mạng, cho nghỉ, hoặc dùng -force", lag.OldTrust)
	}
	if err := keys.Rotate(dir, *out, pass, *what, time.Now()); err != nil {
		return err
	}
	if err := store.Tx(ctx, pool, func(q *db.Queries) error { return record(ctx, q, who, "keys.rotate", "keys", *what) }); err != nil {
		return err
	}
	fmt.Println("Đã tạo bộ khóa mới trong", *out)
	fmt.Println("1. Trỏ DLP_KEY_DIR tới thư mục này rồi khởi động lại dlp-server.")
	fmt.Println("2. Cất mọi file OFFLINE-*.key vào két, xóa khỏi server.")
	fmt.Println("3. Chờ key-status về 0 hết rồi chạy retire-keys, khởi động lại lần nữa và hủy thư mục khóa cũ.")
	return nil
}

func retireKeys(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	force := fs.Bool("force", false, "bỏ khóa cũ ngay, dùng khi khóa cũ bị lộ; máy chưa theo kịp sẽ mất policy hoặc phải ghi danh lại")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	dir, _, set, err := loadKeys()
	if err != nil {
		return err
	}
	if !set.Rotated() {
		return errors.New("không có khóa cũ nào để bỏ")
	}
	lag, err := trust.Lag(ctx, db.New(pool), set)
	if err != nil {
		return err
	}
	if left := lag.OldTrust + lag.OldCertificate + lag.OldPolicy + lag.OldCommands; left > 0 && !*force {
		return errors.New("còn máy hoặc lệnh phụ thuộc khóa cũ, xem key-status; khóa cũ bị lộ thì dùng -force")
	}
	if err := keys.RetireOld(dir); err != nil {
		return err
	}
	if err := store.Tx(ctx, pool, func(q *db.Queries) error { return record(ctx, q, who, "keys.retire", "keys", set.Command.KeyID()) }); err != nil {
		return err
	}
	fmt.Println("Đã bỏ khóa cũ. Khởi động lại dlp-server để có hiệu lực.")
	return nil
}

func purgeExpired(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor := actorFlag(fs)
	security, web := fs.Int("security-days", 180, "số ngày lưu log SECURITY"), fs.Int("web-days", 90, "số ngày lưu log WEB")
	yes := fs.Bool("yes", false, "xóa thật; không có thì chỉ liệt kê")
	fs.Parse(args)
	list, err := retention.Expired(ctx, pool, time.Duration(*security)*24*time.Hour, time.Duration(*web)*24*time.Hour, time.Now())
	if err != nil {
		return err
	}
	if *yes && len(list) > 0 {
		who, err := actor()
		if err != nil {
			return err
		}
		archive, err := worm.FromEnv(ctx)
		if err != nil {
			return err
		}
		for i := range list {
			if err := retention.Purge(ctx, pool, archive, &list[i], who); err != nil {
				return err
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"deleted": *yes, "partitions": list})
}

func rolloutFlag(fs *flag.FlagSet) func() (int16, error) {
	pct := fs.Int("rollout", 5, "phần trăm số máy nhận bản này; nên đi 5, 25 rồi 100")
	return func() (int16, error) {
		if *pct < 0 || *pct > 100 {
			return 0, errors.New("-rollout phải từ 0 tới 100")
		}
		return int16(*pct), nil
	}
}

func publishRelease(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor, rollout := actorFlag(fs), rolloutFlag(fs)
	file := fs.String("msi", "", "file cài đặt; chữ ký nằm cạnh nó, tên thêm .json")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	pct, err := rollout()
	if err != nil {
		return err
	}
	pkg, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*file + ".json")
	if err != nil {
		return err
	}
	var signed release.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		return err
	}
	m, err := signed.Read(pkg)
	if err != nil {
		return err
	}
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := q.InsertRelease(ctx, db.InsertReleaseParams{
			Version: m.Version, Manifest: signed.Manifest, Signature: signed.Signature, KeyID: signed.KeyID, Package: pkg, RolloutPct: pct, CreatedBy: who,
		}); err != nil {
			return err
		}
		return record(ctx, q, who, "release.publish", "agent_release", m.Version)
	})
	if err == nil {
		fmt.Printf("Đã phát hành %s cho %d%% số máy.\n", m.Version, pct)
	}
	return err
}

func rolloutRelease(ctx context.Context, pool *pgxpool.Pool, fs *flag.FlagSet, args []string) error {
	actor, rollout := actorFlag(fs), rolloutFlag(fs)
	version := fs.String("version", "", "phiên bản đã phát hành")
	fs.Parse(args)
	who, err := actor()
	if err != nil {
		return err
	}
	pct, err := rollout()
	if err != nil {
		return err
	}
	return store.Tx(ctx, pool, func(q *db.Queries) error {
		n, err := q.SetReleaseRollout(ctx, db.SetReleaseRolloutParams{Version: *version, RolloutPct: pct})
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("chưa phát hành bản %q", *version)
		}
		return record(ctx, q, who, "release.rollout", "agent_release", *version)
	})
}
