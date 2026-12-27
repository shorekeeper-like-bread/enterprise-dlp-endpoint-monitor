package app_test

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"congty.vn/dlp/server/internal/anchor"
	"congty.vn/dlp/server/internal/app"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/retention"
	"congty.vn/dlp/server/internal/s3test"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/worm"
)

func (e *env) worm() worm.Store {
	e.Helper()
	w, err := worm.Open(e.ctx, worm.Config{URL: "file:///" + strings.TrimPrefix(filepath.ToSlash(e.TempDir()), "/")})
	check(e.T, err)
	return w
}

func (e *env) anchors(w worm.Store) anchor.Report {
	e.Helper()
	r, err := anchor.Verify(e.ctx, e.q, w, time.Time{})
	check(e.T, err)
	return r
}

func (e *env) send(conn grpc.ClientConnInterface, s *simagent.Spool, files int) {
	e.Helper()
	addFiles(e.T, s, files)
	acked, err := upload(e.ctx, conn, batch(e.T, s, files))
	check(e.T, err)
	check(e.T, s.Ack(acked))
}

// tamper giả làm chủ sở hữu database: tắt trigger rồi sửa thẳng.
func (e *env) tamper(table string, statements ...string) {
	e.Helper()
	check(e.T, pgx.BeginFunc(e.ctx, e.owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, "SET LOCAL session_replication_role = replica"); err != nil {
			return err
		}
		for _, s := range statements {
			if _, err := tx.Exec(e.ctx, s); err != nil {
				return err
			}
		}
		return nil
	}))
}

func TestAnchorsCatchOwner(t *testing.T) {
	e := newEnv(t)
	w := e.worm()
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	e.send(conn, s, 5)
	check(t, anchor.Run(e.ctx, e.app, w))
	e.send(conn, s, 3)
	check(t, anchor.Run(e.ctx, e.app, w))
	if r := e.anchors(w); r.Anchors != 2 || len(r.Problems) != 0 {
		t.Fatalf("chưa ai sửa gì: %+v", r)
	}

	// Xóa sạch phần đuôi và sửa cả con trỏ: chuỗi còn lại tự nó vẫn hợp lệ.
	e.tamper("audit_logs", "DELETE FROM audit_logs WHERE seq > 5", "DELETE FROM audit_batches WHERE last_seq > 5",
		"UPDATE audit_chain_heads h SET last_seq = 5, head_hash = (SELECT head_hash FROM audit_batches WHERE last_seq = 5) WHERE stream = 'SECURITY'")
	if r := e.verify(); len(r.Problems) != 0 {
		t.Fatalf("bài test phải tạo ra chuỗi tự nhất quán: %+v", r.Problems)
	}
	if r := e.anchors(w); len(r.Problems) != 1 || r.Problems[0].DeviceID != id.DeviceID || r.Problems[0].Seq != 8 {
		t.Fatalf("kho WORM phải lộ phần đuôi bị xóa: %+v", r.Problems)
	}
}

type deadStore struct{ worm.Store }

func (deadStore) List(context.Context, string) ([]worm.Entry, error) {
	return nil, errors.New("kho hỏng")
}

// TestDailyAudit chạy bằng tài khoản của server, không phải chủ database.
func TestDailyAudit(t *testing.T) {
	e := newEnv(t)
	w := e.worm()
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	e.send(conn, s, 5)
	check(t, anchor.Run(e.ctx, e.app, w))
	audit := func(w worm.Store, want, alerts int) {
		t.Helper()
		n, err := app.Audit(e.ctx, e.app, w)
		check(t, err)
		if got := e.alerts("tamper"); n != want || got != alerts {
			t.Fatalf("thấy %d chỗ, %d báo động; cần %d và %d", n, got, want, alerts)
		}
	}
	audit(w, 0, 0)
	audit(nil, 0, 0) // chưa cấu hình kho
	e.tamper("audit_logs", "UPDATE audit_logs SET payload_raw = payload_raw || ' ' WHERE seq = 3")
	audit(w, 1, 1)
	audit(w, 1, 1) // chưa ai xem thì không chồng thêm báo động
	_, err := e.owner.Exec(e.ctx, "UPDATE fleet_alerts SET acked_at = now()")
	check(t, err)
	audit(w, 1, 2) // bấm đã xem mà log vẫn sai thì hôm sau báo lại

	// Kho hỏng: vẫn báo chỗ sai trong DB, và báo là chưa kiểm được kho.
	_, err = e.owner.Exec(e.ctx, "UPDATE fleet_alerts SET acked_at = now()")
	check(t, err)
	if n, err := app.Audit(e.ctx, e.app, deadStore{}); n != 1 || err == nil || e.alerts("tamper") != 3 {
		t.Fatalf("kho hỏng: %d chỗ, lỗi %v, %d báo động", n, err, e.alerts("tamper"))
	}
}

// TestAnchorsCatchStoreRewrite: kẻ chiếm được server có cả quyền chủ database lẫn khóa ghi kho S3.
func TestAnchorsCatchStoreRewrite(t *testing.T) {
	e := newEnv(t)
	s3 := s3test.New()
	defer s3.Close()
	s3.Lock()
	w, err := worm.Open(e.ctx, worm.Config{URL: "s3://log/dlp?endpoint=" + s3.URL, AccessKey: "a", SecretKey: "b", Retention: 24 * time.Hour})
	check(t, err)
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	for _, n := range []int{5, 3, 2} {
		e.send(conn, s, n)
		check(t, anchor.Run(e.ctx, e.app, w))
	}
	if r := e.anchors(w); r.Anchors != 3 || len(r.Problems) != 0 {
		t.Fatalf("chưa ai sửa gì: %+v", r)
	}
	// Xóa phần đuôi trong DB và cả biên nhận, rồi đè lần neo 2 bằng bản hợp lệ của lần 1, xóa lần neo 3.
	e.tamper("audit_logs", "DELETE FROM audit_logs WHERE seq > 5", "DELETE FROM audit_batches WHERE last_seq > 5",
		"UPDATE audit_chain_heads h SET last_seq = 5, head_hash = (SELECT head_hash FROM audit_batches WHERE last_seq = 5) WHERE stream = 'SECURITY'",
		"DELETE FROM chain_anchors WHERE id > (SELECT min(id) FROM chain_anchors)")
	keys := s3.Keys()
	s3.Add(keys[1], s3test.Version{Body: s3.Versions(keys[0])[0].Body})
	s3.Add(keys[2], s3test.Version{Deleted: true})
	var touched, lost int
	for _, p := range e.anchors(w).Problems {
		switch {
		case strings.HasPrefix(p.Kind, "có người ghi đè hoặc xóa"):
			touched++
		case p.DeviceID == id.DeviceID && (p.Seq == 8 || p.Seq == 10):
			lost++
		default:
			t.Errorf("báo thừa: %+v", p)
		}
	}
	if touched != 2 || lost != 2 {
		t.Fatalf("lộ %d object bị động vào, %d đoạn log bị xóa; cần 2 và 2", touched, lost)
	}
}

func TestAnchorsCatchAdminRewrite(t *testing.T) {
	e := newEnv(t)
	w := e.worm()
	e.login("policy_admin").employee(true)
	check(t, anchor.Run(e.ctx, e.app, w))
	// Viết lại dòng cuối rồi tính lại hash cho khớp: nhật ký quản trị không có chữ ký nên chuỗi vẫn hợp lệ.
	last, err := e.q.LastAdminAction(e.ctx)
	check(t, err)
	var prev, payload []byte
	check(t, e.owner.QueryRow(e.ctx, "SELECT prev_hash, payload_raw FROM admin_actions WHERE id = $1", last.ID).Scan(&prev, &payload))
	forged := []byte(strings.Replace(string(payload), "enrollment_token.create", "enrollment_token.xxxxxx", 1))
	if string(forged) == string(payload) {
		t.Fatalf("không giả được: %s", payload)
	}
	check(t, pgx.BeginFunc(e.ctx, e.owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(e.ctx, "SET LOCAL session_replication_role = replica"); err != nil {
			return err
		}
		_, err := tx.Exec(e.ctx, "UPDATE admin_actions SET payload_raw = $1, row_hash = $2 WHERE id = $3", forged, chain.AdminHash(prev, forged), last.ID)
		return err
	}))
	if r := e.anchors(w); len(r.Problems) != 1 || r.Problems[0].Stream != "ADMIN" || r.Problems[0].Seq != last.ID {
		t.Fatalf("kho WORM phải lộ nhật ký quản trị bị viết lại: %+v", r.Problems)
	}
}

// TestRestoreFromBackup khôi phục từ bản server tự sao lưu, trong khi máy trạm đã đi xa hơn bản sao lưu.
func TestRestoreFromBackup(t *testing.T) {
	dump, restore := os.Getenv("DLP_TEST_PG_DUMP"), os.Getenv("DLP_TEST_PG_RESTORE")
	if dump == "" || restore == "" {
		t.Skip("cần pg_dump; chạy: python scripts/dev.py test")
	}
	e := newEnv(t)
	w := e.worm()
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	locker := &simagent.Locker{ID: id}
	serve := func(conn grpc.ClientConnInterface) context.CancelFunc {
		ctx, cancel := context.WithCancel(e.ctx)
		go locker.Serve(ctx, conn, nil)
		return cancel
	}
	lock := func(c *client, action string) {
		l := c.lock(id.DeviceID, action)
		eventually(t, action, func() bool { return c.state(l) == "APPLIED" })
	}
	responder, policyAdmin := e.login("responder"), e.login("policy_admin")
	e.send(conn, s, 5)
	stop := serve(conn)
	lock(responder, "SOFT_LOCK")
	check(t, anchor.Run(e.ctx, e.app, w))

	// Dùng đúng tài khoản của server: nó chỉ đọc và thêm được, không sửa được log.
	saved := &backup.Config{Dir: t.TempDir(), PgDump: dump, URL: e.app.Config().ConnString(), Master: e.keys.Master}
	path, err := saved.Run(e.ctx)
	check(t, err)
	sealed, err := os.Open(path)
	check(t, err)
	defer sealed.Close()
	file := filepath.Join(t.TempDir(), "backup.dump")
	plain, err := os.Create(file)
	check(t, err)
	check(t, errors.Join(backup.Open(e.keys.Master, sealed, plain), plain.Close()))

	// Sau bản sao lưu: thêm log, khóa mở thêm, gia hạn chứng chỉ, máy đã nhận policy bản 7.
	e.send(conn, s, 4)
	lock(responder, "UNLOCK")
	lock(responder, "SOFT_LOCK")
	lock(responder, "UNLOCK")
	csr, err := simagent.CSR(id.Key)
	check(t, err)
	renewed, err := dlpv1.NewEnrollmentClient(conn).RenewCertificate(e.ctx, &dlpv1.RenewRequest{CsrDer: csr})
	check(t, err)
	fresh := *id
	fresh.Cert = tls.Certificate{Certificate: renewed.CertificateChainDer, PrivateKey: id.Key}
	check(t, anchor.Run(e.ctx, e.app, w))
	before := e.anchors(w)
	if before.Anchors != 2 || len(before.Problems) != 0 {
		t.Fatalf("trước khi mất DB: %+v", before)
	}
	stop()
	e.stop()

	e.createDB()
	if out, err := exec.CommandContext(e.ctx, restore, "--no-owner", "-d", e.pg.String(), file).CombinedOutput(); err != nil {
		t.Fatalf("pg_restore: %v %s", err, out)
	}
	e.connect()
	e.start("127.0.0.1:0", "127.0.0.1:0")

	// Chưa khai báo thì vẫn chặt như cũ, và kho WORM báo thiếu log.
	addFiles(t, s, 2)
	next := batch(t, s, 2)
	_, err = upload(e.ctx, e.dial(id), next)
	wantCode(t, err, codes.OutOfRange)
	_, err = upload(e.ctx, e.dial(&fresh), next)
	wantCode(t, err, codes.Unauthenticated)
	if r := e.anchors(w); len(r.Problems) == 0 {
		t.Error("DB lùi về bản cũ mà không khai báo thì phải bị báo")
	}

	actor := policy.System
	now := time.Now().UTC().Truncate(time.Microsecond)
	check(t, anchor.DeclareRestore(e.ctx, e.q, w, anchor.Restore{
		ID: uuid.New(), RestoredAt: now, AcceptUntil: now.Add(time.Hour), ActorID: actor, Reason: "Hỏng ổ đĩa, dùng bản sao lưu đêm qua",
	}))
	conn = e.dial(&fresh)
	acked, err := upload(e.ctx, conn, next)
	check(t, err)
	check(t, s.Ack(acked))
	r := e.verify()
	if r.Gaps != 1 || len(r.Problems) != 0 {
		t.Fatalf("chuỗi sau khi nối tiếp: %d đoạn mất, lỗi %+v", r.Gaps, r.Problems)
	}
	if a := e.anchors(w); a.Lost == 0 || len(a.Restores) != 1 || len(a.Problems) != 0 {
		t.Fatalf("đối chiếu sau khi khai báo: %+v", a)
	}

	// Mỗi chuỗi chỉ được một lần: máy không thể nhảy cóc tiếp để giấu log.
	addFiles(t, s, 2)
	check(t, s.Ack(acked+1))
	_, err = upload(e.ctx, conn, batch(t, s, 1))
	wantCode(t, err, codes.OutOfRange)

	// Lệnh khóa và policy phải vượt số máy đang giữ, nếu không máy coi là đồ cũ.
	if locker.LastSeq != 4 {
		t.Fatalf("máy đã chạy tới lệnh %d", locker.LastSeq)
	}
	defer serve(conn)()
	eventually(t, "máy báo số lệnh đã chạy", func() bool {
		d, err := e.q.GetDevice(e.ctx, uuid.MustParse(id.DeviceID))
		return err == nil && d.LastAppliedCommandSeq == 4
	})
	lock(responder, "SOFT_LOCK")
	_, err = e.owner.Exec(e.ctx, "UPDATE devices SET policy_version = 7")
	check(t, err)
	if code := policyAdmin.publish(100, nil); code != 200 {
		t.Fatalf("phát hành: %d", code)
	}
	if b := e.bundle(id, conn, 7); b == nil || b.Version != 8 {
		t.Fatalf("máy đang giữ bản 7 phải nhận được bản 8: %+v", b)
	}

	// Sau khi khôi phục, sửa log cũ vẫn bị lộ.
	e.tamper("audit_logs", "DELETE FROM audit_batches WHERE last_seq = 5", "DELETE FROM audit_logs WHERE seq = 5")
	if a := e.anchors(w); len(a.Problems) == 0 {
		t.Error("lần khôi phục không được che việc sửa log có trước bản sao lưu")
	}
}

func TestAutomaticBackup(t *testing.T) {
	dump := os.Getenv("DLP_TEST_PG_DUMP")
	if dump == "" {
		t.Skip("cần pg_dump; chạy: python scripts/dev.py test")
	}
	e := newEnv(t)
	e.backup = &backup.Config{Dir: filepath.Join(t.TempDir(), "sao-luu"), PgDump: dump, URL: e.app.Config().ConnString(), Master: e.keys.Master}
	e.stop()
	e.start("127.0.0.1:0", "127.0.0.1:0")
	eventually(t, "server tự sao lưu", func() bool { last, err := e.backup.Last(); return err == nil && !last.IsZero() })
	if e.alerts("backup") != 0 {
		t.Error("sao lưu được mà vẫn báo động")
	}
	// Bật lại trong ngày thì không chép thêm bản nữa.
	e.stop()
	e.start("127.0.0.1:0", "127.0.0.1:0")
	e.login("viewer")
	if files, _ := os.ReadDir(e.backup.Dir); len(files) != 1 {
		t.Errorf("có %d file", len(files))
	}
	// pg_dump hỏng thì chủ phải biết, và không để lại file dở dang.
	e.stop()
	e.backup = &backup.Config{Dir: t.TempDir(), PgDump: dump, URL: strings.Replace(e.backup.URL, "/dlp_test_", "/khong_co_", 1), Master: e.keys.Master}
	e.start("127.0.0.1:0", "127.0.0.1:0")
	eventually(t, "báo động sao lưu hỏng", func() bool { return e.alerts("backup") == 1 })
	if files, _ := os.ReadDir(e.backup.Dir); len(files) != 0 {
		t.Errorf("còn file dở dang: %v", files)
	}
}

func TestPurgeExpired(t *testing.T) {
	e := newEnv(t)
	w := e.worm()
	id, conn := e.device()
	actor := policy.System
	s := simagent.NewSpool(id, chain.StreamSecurity)
	e.send(conn, s, 5)
	e.stop()

	// Dời 5 event đầu về một phân vùng cũ của năm trước.
	_, err := e.owner.Exec(e.ctx, `CREATE TABLE audit_logs_security_2020_01 PARTITION OF audit_logs_security FOR VALUES FROM ('2020-01-01Z') TO ('2020-02-01Z')`)
	check(t, err)
	e.tamper("audit_logs", "UPDATE audit_logs SET received_at = '2020-01-15Z'", "UPDATE audit_batches SET received_at = '2020-01-15Z'")
	_, err = e.owner.Exec(e.ctx, "INSERT INTO incidents (id, device_id, max_score, opened_at) VALUES ($1, $2, 90, '2020-01-15Z')", uuid.New(), id.DeviceID)
	check(t, err)

	if _, err := retention.Expired(e.ctx, e.owner, time.Hour, time.Hour, time.Now()); err == nil {
		t.Error("thời hạn lưu một giờ phải bị từ chối")
	}
	const day = 24 * time.Hour
	list, err := retention.Expired(e.ctx, e.owner, 180*day, 90*day, time.Now())
	check(t, err)
	if len(list) != 1 || list[0].Name != "audit_logs_security_2020_01" {
		t.Fatalf("hết hạn: %+v", list)
	}
	if err := retention.Purge(e.ctx, e.owner, nil, &list[0], actor); err == nil || !strings.Contains(err.Error(), "sự cố đang mở") {
		t.Fatalf("còn sự cố đang mở mà không có kho WORM thì không được xóa: %v", err)
	}
	list[0].Held = 0
	check(t, retention.Purge(e.ctx, e.owner, w, &list[0], actor))
	var left int
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM audit_logs WHERE stream = 'SECURITY'").Scan(&left))
	held, err := w.List(e.ctx, "holds/")
	check(t, err)
	if left != 0 || len(held) != 1 || list[0].Held != 5 {
		t.Fatalf("còn %d event, giữ %d file, %d event", left, len(held), list[0].Held)
	}
	body, err := w.Get(e.ctx, held[0])
	check(t, err)
	if n := strings.Count(string(body), "\n"); n != 5 {
		t.Errorf("file giữ có %d dòng", n)
	}
	if err := retention.Purge(e.ctx, e.app, w, &list[0], actor); err == nil {
		t.Error("tài khoản của server không được xóa log")
	}

	// Log mới nối tiếp phần đã xóa vẫn kiểm được.
	e.start("127.0.0.1:0", "127.0.0.1:0")
	e.send(e.dial(id), s, 2)
	if r := e.verify(); len(r.Problems) != 0 {
		t.Fatalf("chuỗi sau khi xóa phân vùng: %+v", r.Problems)
	}
}

func TestSilentDevices(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	e.send(conn, s, 1)
	seen := func(ago string) {
		_, err := e.owner.Exec(e.ctx, "UPDATE devices SET last_seen_at = now() - $1::text::interval", ago)
		check(t, err)
	}
	run := func() { check(t, app.Silent(e.ctx, db.New(e.app), func(uuid.UUID) {})) }
	status := func() (s string) {
		_ = e.owner.QueryRow(e.ctx, "SELECT status FROM incidents WHERE rule_ids = ARRAY['R-OPS-03'] ORDER BY opened_at DESC LIMIT 1").Scan(&s)
		return s
	}
	_, err := e.owner.Exec(e.ctx, "SELECT 1")
	check(t, err)
	seen("5 minutes")
	run()
	if status() != "" {
		t.Error("mất liên lạc 5 phút chưa phải sự cố")
	}
	seen("20 minutes")
	run()
	run()
	if status() != "open" || e.incidents(id.DeviceID) != 1 {
		t.Fatalf("phải có đúng một sự cố đang mở: %q, %d", status(), e.incidents(id.DeviceID))
	}
	seen("0")
	run()
	if status() != "open" {
		t.Error("máy vừa nối lại nhưng chưa gửi log thì chưa được đóng")
	}
	e.send(conn, s, 1)
	run()
	if status() != "closed" {
		t.Error("máy trở lại, log liền mạch thì đóng")
	}

	// Báo tắt máy trước rồi mới im lặng: bình thường.
	check(t, s.Add("system.power", "AGENT", "INFO", 0, map[string]any{"state": "shutdown"}))
	acked, err := upload(e.ctx, conn, batch(t, s, 1))
	check(t, err)
	check(t, s.Ack(acked))
	_, err = e.owner.Exec(e.ctx, "UPDATE devices SET last_seen_at = now() - interval '16 minutes'")
	check(t, err)
	run()
	if e.incidents(id.DeviceID) != 1 {
		t.Error("tắt máy bình thường không phải sự cố")
	}

	// Cả loạt máy cùng mất: một báo động, không phải hàng loạt sự cố.
	_, err = e.owner.Exec(e.ctx, `INSERT INTO devices (id, hostname, serial_number, os_platform, os_version, agent_version, enroll_state, last_seen_at)
		SELECT gen_random_uuid(), 'M' || g, 'S' || g, 'windows', '11', '1', 'active', now() - interval '20 minutes' FROM generate_series(1, 12) g`)
	check(t, err)
	run()
	run()
	var incidents, alerts int
	check(t, e.owner.QueryRow(e.ctx, "SELECT (SELECT count(*) FROM incidents), (SELECT count(*) FROM fleet_alerts WHERE kind = 'outage')").Scan(&incidents, &alerts))
	if incidents != 1 || alerts != 1 {
		t.Errorf("mất cả loạt: %d sự cố, %d báo động", incidents, alerts)
	}
}
