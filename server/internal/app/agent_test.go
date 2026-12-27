package app_test

import (
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/verify"
)

func addFiles(t *testing.T, s *simagent.Spool, n int) {
	t.Helper()
	for i := range n {
		check(t, s.Add("file.created", "FILE", "INFO", 0, map[string]any{"path": fmt.Sprintf(`D:\src\%d.rs`, i), "size_bytes": i}))
	}
}

func batch(t *testing.T, s *simagent.Spool, n int) *dlpv1.AuditBatch {
	t.Helper()
	b, err := s.Batch(n)
	check(t, err)
	return b
}

func TestEnrollment(t *testing.T) {
	e := newEnv(t)
	c := e.login("policy_admin")
	owner, token := c.employee(true)
	serial := uuid.NewString()
	id, err := e.target.Enroll(e.ctx, token, serial)
	check(t, err)
	if !id.Active || len(id.RecoveryKey) != 32 {
		t.Error("nhân viên đã nhận thông báo thì máy phải active và có khóa khôi phục")
	}
	_, err = e.target.Enroll(e.ctx, token, uuid.NewString())
	wantCode(t, err, codes.PermissionDenied) // token dùng lại
	_, err = e.target.Enroll(e.ctx, "khong-ton-tai", uuid.NewString())
	wantCode(t, err, codes.PermissionDenied)

	_, token = c.employee(true)
	// Mã cài tự kích hoạt cũng không chiếm được máy đang chạy: trùng serial thì phải chờ người xác nhận.
	thief, err := e.target.Enroll(e.ctx, token, serial)
	check(t, err)
	if thief.Active {
		t.Error("máy trùng serial với máy đang chạy phải chờ xác nhận")
	}
	_, err = dlpv1.NewPolicyClient(e.dial(id)).GetBundle(e.ctx, &dlpv1.GetBundleRequest{})
	check(t, err) // máy đang chạy không bị ảnh hưởng

	_, token = c.employee(true)
	_, err = e.target.EnrollAs(e.ctx, token, "", "PC-X")
	wantCode(t, err, codes.InvalidArgument)
	if _, err = e.target.Enroll(e.ctx, token, uuid.NewString()); err != nil {
		t.Errorf("lần ghi danh lỗi không được đốt token: %v", err)
	}

	pendingOwner, token := c.employee(false)
	id, err = e.target.Enroll(e.ctx, token, uuid.NewString())
	check(t, err)
	conn := e.dial(id)
	policy := func() error {
		_, err := dlpv1.NewPolicyClient(conn).GetBundle(e.ctx, &dlpv1.GetBundleRequest{})
		return err
	}
	wantCode(t, policy(), codes.FailedPrecondition)
	approve := "/api/v1/devices/" + id.DeviceID + "/approve"
	if code := c.call("POST", approve, map[string]any{"owner_user_id": pendingOwner}, nil); code != 409 {
		t.Errorf("duyệt máy khi nhân viên chưa nhận thông báo: %d", code)
	}
	if code := c.call("POST", approve, map[string]any{"owner_user_id": owner}, nil); code != 204 {
		t.Errorf("duyệt máy: %d", code)
	}
	check(t, policy())

	var tok struct{ Token string }
	c.call("POST", "/api/v1/enrollment-tokens", map[string]any{"expected_serial": "DUNG"}, &tok)
	_, err = e.target.Enroll(e.ctx, tok.Token, "SAI")
	wantCode(t, err, codes.PermissionDenied)
}

func TestCertificateRules(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	spool := simagent.NewSpool(id, chain.StreamSecurity)
	addFiles(t, spool, 1)
	good := batch(t, spool, 1)

	_, err := upload(e.ctx, e.dial(nil), good)
	wantCode(t, err, codes.Unauthenticated) // không chứng chỉ

	other := proto.Clone(good).(*dlpv1.AuditBatch)
	other.DeviceId = uuid.NewString()
	_, err = upload(e.ctx, conn, other)
	wantCode(t, err, codes.PermissionDenied) // device_id lệch chứng chỉ

	// issue tạo chứng chỉ cho cùng máy với hạn tùy ý, có mặt trong DB.
	device := uuid.MustParse(id.DeviceID)
	issue := func(ca pki.CA, issuedAt time.Time) *simagent.Identity {
		csr, err := simagent.CSR(id.Key)
		check(t, err)
		cert, err := ca.IssueDevice(csr, device, issuedAt)
		check(t, err)
		check(t, e.q.CreateDeviceCertificate(e.ctx, db.CreateDeviceCertificateParams{
			SerialHex: pki.SerialHex(cert), DeviceID: device, SpkiSha256: pki.SPKIPin(cert), SpkiDer: cert.RawSubjectPublicKeyInfo, NotAfter: cert.NotAfter,
		}))
		copied := *id
		copied.Cert = tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: id.Key}
		return &copied
	}
	expired := func(ago time.Duration) time.Time { return time.Now().Add(-pki.DeviceCertTTL - ago) }

	old := e.dial(issue(e.keys.CA, expired(60*24*time.Hour)))
	_, err = upload(e.ctx, old, good)
	wantCode(t, err, codes.Unauthenticated)
	csr, err := simagent.CSR(id.Key)
	check(t, err)
	renewed, err := dlpv1.NewEnrollmentClient(old).RenewCertificate(e.ctx, &dlpv1.RenewRequest{CsrDer: csr})
	check(t, err)
	fresh := *id
	fresh.Cert = tls.Certificate{Certificate: renewed.CertificateChainDer, PrivateKey: id.Key}
	_, err = upload(e.ctx, e.dial(&fresh), good)
	check(t, err)

	_, err = dlpv1.NewEnrollmentClient(e.dial(issue(e.keys.CA, expired(181*24*time.Hour)))).RenewCertificate(e.ctx, &dlpv1.RenewRequest{CsrDer: csr})
	wantCode(t, err, codes.Unavailable) // bắt tay TLS bị từ chối

	key, err := pki.NewKey()
	check(t, err)
	fake, err := pki.NewRoot("Giả", key, time.Now())
	check(t, err)
	_, err = upload(e.ctx, e.dial(issue(pki.CA{Cert: fake, Key: key}, time.Now())), good)
	wantCode(t, err, codes.Unavailable) // CA lạ

	wrongPin := e.target
	wrongPin.Pins = [][]byte{make([]byte, 32)}
	bad, err := wrongPin.Dial(id)
	check(t, err)
	defer bad.Close()
	_, err = upload(e.ctx, bad, good)
	wantCode(t, err, codes.Unavailable) // agent từ chối server không đúng pin

	// Thu hồi phải cắt cả stream đang mở.
	closed := make(chan error, 1)
	open := make(chan *simagent.Command, 1)
	go func() {
		closed <- (&simagent.Locker{ID: id}).Serve(e.ctx, conn, func(c *simagent.Command) { open <- c })
	}()
	e.login("responder").lock(id.DeviceID, "SOFT_LOCK")
	<-open
	if code := e.login("policy_admin").call("POST", "/api/v1/devices/"+id.DeviceID+"/revoke", map[string]any{"reason": "Máy bị mất, cần thu hồi"}, nil); code != 204 {
		t.Fatalf("thu hồi: %d", code)
	}
	select {
	case err := <-closed:
		t.Logf("stream đóng: %v", err)
	case <-time.After(2 * time.Second):
		t.Error("stream vẫn mở sau khi thu hồi")
	}
	_, err = upload(e.ctx, conn, good)
	wantCode(t, err, codes.PermissionDenied)
	_, err = dlpv1.NewEnrollmentClient(conn).RenewCertificate(e.ctx, &dlpv1.RenewRequest{CsrDer: csr})
	wantCode(t, err, codes.PermissionDenied)
}

func TestIngestDeduplicatesAndDetectsForks(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	addFiles(t, s, 10)
	first := batch(t, s, 6)

	// Cùng một batch gửi 8 lần đồng thời, như khi mất ACK và nối lại.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if acked, err := upload(e.ctx, conn, first); err != nil || acked != 6 {
				t.Errorf("acked = %d, %v", acked, err)
			}
		})
	}
	wg.Wait()
	all := batch(t, s, 10) // chồng lên phần đã nhận
	if acked, err := upload(e.ctx, conn, all); err != nil || acked != 10 {
		t.Errorf("acked = %d, %v", acked, err)
	}
	if acked, err := upload(e.ctx, conn, first); err != nil || acked != 10 {
		t.Errorf("gửi lại batch cũ: acked = %d, %v", acked, err)
	}
	if r := e.verify(); len(r.Problems) != 0 || r.Events != 10 {
		t.Errorf("verify: %+v", r)
	}

	check(t, s.Ack(10))
	addFiles(t, s, 5)
	check(t, s.Ack(12))
	_, err := upload(e.ctx, conn, batch(t, s, 5)) // bắt đầu từ 13, server chờ 11
	wantCode(t, err, codes.OutOfRange)
	if st, ok := status.Convert(err).Details()[0].(*dlpv1.ChainState); !ok || st.ExpectedSeq != 11 {
		t.Errorf("chi tiết lỗi = %v", status.Convert(err).Details())
	}

	fork := simagent.NewSpool(id, chain.StreamSecurity)
	addFiles(t, fork, 8)
	_, err = upload(e.ctx, conn, batch(t, fork, 8))
	wantCode(t, err, codes.Aborted)
	addFiles(t, fork, 4)
	_, err = upload(e.ctx, conn, batch(t, fork, 12))
	wantCode(t, err, codes.Aborted)
	if n := e.incidents(id.DeviceID); n != 1 {
		t.Errorf("rẽ nhánh phải mở đúng 1 sự cố, có %d", n)
	}

	forged := proto.Clone(all).(*dlpv1.AuditBatch)
	forged.Signature[len(forged.Signature)-1] ^= 1
	_, err = upload(e.ctx, conn, forged)
	wantCode(t, err, codes.InvalidArgument)
	if n := e.incidents(id.DeviceID); n != 2 {
		t.Errorf("chữ ký sai phải mở sự cố riêng, có %d", n)
	}
}

func TestIngestNeverJamsOnBadEvents(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	web := simagent.NewSpool(id, chain.StreamWeb)
	check(t, s.Add("usb.file_written", "USB", "HIGH", 70, map[string]any{"name": "a\x00b", "nested": []any{"x\x00"}, "file_sha256": "ff"}))
	s.AddRaw([]byte("không phải JSON"))
	s.AddRaw([]byte(`{"event_id":"` + uuid.NewString() + `","device_id":"` + id.DeviceID + `","stream":"SECURITY","seq":4,"occurred_at":"2027-01-01T00:00:00.000Z","event_type":"x","category":"FILE","severity":"INFO","risk_score":0,"details":{"n":1e400,"s":"\ud800"}}`))
	s.AddTombstone(chain.PayloadHash([]byte("event đã bỏ")))
	check(t, s.Add("agent.start", "KHONG_CO", "INFO", 0, nil))
	addFiles(t, s, 1)
	check(t, web.Add("web.visit", "WEB_ACCESS", "INFO", 0, map[string]any{"host": "example.test"}))
	check(t, web.Add("web.visit", "FILE", "INFO", 0, nil)) // sai chuỗi
	for _, sp := range []*simagent.Spool{s, web} {
		_, err := upload(e.ctx, conn, batch(t, sp, 500))
		check(t, err)
	}
	// Payload 3 khai seq=4 trong khi phong bì là 3: chuỗi bị đánh dấu hỏng, log vẫn lưu.
	if n := e.incidents(id.DeviceID); n != 1 {
		t.Errorf("số sự cố = %d", n)
	}
	r := e.verify()
	if len(r.Problems) != 0 || r.Events != 8 || r.Tombstones != 1 {
		t.Errorf("verify: %+v", r)
	}
	var found int
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM audit_logs WHERE search_text ILIKE '%a\uFFFDb%' AND severity = 2").Scan(&found))
	if found != 1 {
		t.Error("không tìm thấy event USB theo tên file")
	}
}

func TestVerifyPinpointsTampering(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	s := simagent.NewSpool(id, chain.StreamSecurity)
	for range 3 {
		addFiles(t, s, 20)
		b := batch(t, s, 500)
		acked, err := upload(e.ctx, conn, b)
		check(t, err)
		check(t, s.Ack(acked))
	}
	if r := e.verify(); len(r.Problems) != 0 || r.Events != 60 || r.Batches != 3 || r.AdminActions == 0 {
		t.Fatalf("trước khi sửa: %+v", r)
	}

	// Mỗi ca chạy trong transaction có rollback nên các ca độc lập nhau.
	tamper := func(name, sql string, want ...verify.Problem) {
		t.Helper()
		_, err := e.owner.Exec(e.ctx, "ALTER TABLE audit_logs DISABLE TRIGGER USER; ALTER TABLE admin_actions DISABLE TRIGGER USER; CREATE TABLE IF NOT EXISTS keep AS TABLE audit_logs; CREATE TABLE IF NOT EXISTS keep_admin AS TABLE admin_actions")
		check(t, err)
		tag, err := e.owner.Exec(e.ctx, sql)
		check(t, err)
		if tag.RowsAffected() == 0 {
			t.Fatalf("%s: lệnh sửa không trúng dòng nào", name)
		}
		got := e.verify().Problems
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s:\n có  %v\n cần %v", name, got, want)
		}
		_, err = e.owner.Exec(e.ctx, "DELETE FROM audit_logs; INSERT INTO audit_logs SELECT * FROM keep; DELETE FROM admin_actions; INSERT INTO admin_actions SELECT * FROM keep_admin")
		check(t, err)
	}
	at := func(seq int64, kind string) verify.Problem {
		return verify.Problem{DeviceID: id.DeviceID, Stream: chain.StreamSecurity, Seq: seq, Kind: kind}
	}
	tamper("1 byte payload", "UPDATE audit_logs SET payload_raw = set_byte(payload_raw, 40, get_byte(payload_raw, 40) # 1) WHERE seq = 27", at(27, "nội dung hoặc hash bị sửa"))
	tamper("hạ mức độ", "UPDATE audit_logs SET search_text = 'vô hại' WHERE seq = 31", at(31, "cột tra cứu bị sửa"))
	tamper("xóa giữa chuỗi", "DELETE FROM audit_logs WHERE seq = 33", at(33, "thiếu event"))
	tamper("xóa cuối chuỗi", "DELETE FROM audit_logs WHERE seq > 58", at(59, "thiếu event cuối chuỗi"))
	tamper("nhật ký quản trị", "UPDATE admin_actions SET reason = 'khác' WHERE id = 1", verify.Problem{Stream: "ADMIN", Seq: 1, Kind: "cột nhật ký quản trị bị sửa"})

	// Kẻ biết công thức hash: sửa event 25 rồi tính lại mọi hash phía sau trong batch. Chữ ký thiết bị vẫn tố cáo.
	_, err := e.owner.Exec(e.ctx, `DO $$ DECLARE r record; p bytea; h bytea; BEGIN
		FOR r IN SELECT * FROM audit_logs WHERE seq BETWEEN 25 AND 40 ORDER BY seq LOOP
			p := CASE WHEN r.seq = 25 THEN convert_to(replace(convert_from(r.payload_raw, 'UTF8'), '"INFO"', '"HIGH"'), 'UTF8') ELSE r.payload_raw END;
			h := sha256('dlp-event-v1'::bytea || '\x0a'::bytea || coalesce(h, r.prev_hash) || sha256(p));
			UPDATE audit_logs SET payload_raw = p, event_hash = h, severity = CASE WHEN r.seq = 25 THEN 2 ELSE severity END WHERE seq = r.seq;
			UPDATE audit_logs SET prev_hash = h WHERE seq = r.seq + 1;
		END LOOP; END $$`)
	check(t, err)
	if got := e.verify().Problems; len(got) == 0 || got[0].Seq != 40 || !strings.Contains(got[0].Kind, "đã ký") {
		t.Errorf("tính lại hash cả batch phải bị chữ ký phát hiện: %v", got)
	}
}

func TestServerRefusesPrivilegedDatabaseRole(t *testing.T) {
	e := newEnv(t)
	if err := store.CheckAppendOnly(e.ctx, e.owner); err == nil {
		t.Error("server phải từ chối chạy bằng tài khoản sửa được log")
	}
}
