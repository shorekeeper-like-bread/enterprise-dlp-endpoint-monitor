package app_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store/db"
)

type machine struct {
	id     *simagent.Identity
	target simagent.Target
	spool  *simagent.Spool
	locker *simagent.Locker
}

func (m *machine) with(t *testing.T, f func(conn *grpc.ClientConn)) {
	t.Helper()
	conn, err := m.target.Dial(m.id)
	check(t, err)
	defer conn.Close()
	f(conn)
}

// TestRotateKeys xoay khóa ký rồi xoay CA trên fleet giả lập. Mọi máy, kể cả máy tắt suốt lúc xoay khóa ký,
// phải gửi được log và nhận được lệnh ở từng bước.
func TestRotateKeys(t *testing.T) {
	const fleet = 20
	e := newEnv(t)
	dir := e.ownKeys()
	first := e.keys

	machines := make([]*machine, fleet)
	for i := range machines {
		id, _ := e.device()
		machines[i] = &machine{id: id, target: e.target, spool: simagent.NewSpool(id, chain.StreamSecurity), locker: &simagent.Locker{ID: id}}
	}
	asleep := machines[0]
	policyAdmin := e.login("policy_admin")
	if code := policyAdmin.publish(100, nil); code != 200 {
		t.Fatal(code)
	}
	// work: nhận khóa mới, gửi log, báo đang dùng policy mới nhất như heartbeat thật.
	work := func(list []*machine) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make([]error, len(list))
		for i, m := range list {
			wg.Go(func() {
				if errs[i] = m.target.Refresh(e.ctx, m.id); errs[i] != nil {
					return
				}
				conn, err := m.target.Dial(m.id)
				if err != nil {
					errs[i] = err
					return
				}
				defer conn.Close()
				if errs[i] = m.spool.Add("agent.started", "AGENT", "INFO", 0, map[string]any{"n": 1}); errs[i] != nil {
					return
				}
				b, err := m.spool.Batch(10)
				if err != nil {
					errs[i] = err
					return
				}
				acked, err := upload(e.ctx, conn, b)
				if errs[i] = err; err == nil {
					errs[i] = m.spool.Ack(acked)
				}
			})
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("máy %d mất kết nối: %v", i, err)
			}
		}
		ids := make([]string, len(list))
		for i, m := range list {
			ids[i] = m.id.DeviceID
		}
		_, err := e.owner.Exec(e.ctx, "UPDATE devices SET policy_version = (SELECT max(version) FROM policy_bundles) WHERE id = ANY($1::text[]::uuid[])", ids)
		check(t, err)
	}
	lock := func(m *machine, action string) {
		t.Helper()
		m.with(t, func(conn *grpc.ClientConn) {
			ctx, cancel := context.WithCancel(e.ctx)
			done := make(chan struct{})
			go func() { defer close(done); m.locker.Serve(ctx, conn, nil) }()
			defer func() { cancel(); <-done }()
			c := e.login("responder")
			l := c.lock(m.id.DeviceID, action)
			eventually(t, action, func() bool { return c.state(l) == "APPLIED" })
		})
	}
	work(machines)
	lock(machines[1], "SOFT_LOCK")
	if l := e.lag(); l != (db.TrustLagRow{Devices: fleet}) {
		t.Fatalf("trước khi xoay: %+v", l)
	}

	// 1. Khóa ký. Một máy tắt suốt.
	next := filepath.Join(filepath.Dir(dir), "k1")
	check(t, keys.Rotate(dir, next, pass, "signing", time.Now()))
	e.useKeys(next)
	if e.keys.Command.KeyID() == first.Command.KeyID() || len(e.keys.SigningKeys) != 3 {
		t.Fatalf("khóa ký chưa đổi: %d khóa", len(e.keys.SigningKeys))
	}
	// Máy chưa kịp nhận bộ khóa mới vẫn mở khóa được, vì đã biết khóa dự phòng từ lúc ghi danh.
	lock(machines[1], "UNLOCK")
	if err := keys.Rotate(next, next+"x", pass, "signing", time.Now()); err == nil {
		t.Error("lần xoay trước chưa xong mà đã xoay tiếp được")
	}
	work(machines[1:])
	if l := e.lag(); l != (db.TrustLagRow{Devices: fleet, OldTrust: 1, OldPolicy: 1}) {
		t.Fatalf("còn máy đang tắt: %+v", l)
	}
	check(t, keys.RetireOld(next))
	e.useKeys(next)
	if len(e.keys.SigningKeys) != 2 || e.keys.SigningKeys[first.Command.KeyID()] != nil {
		t.Fatal("khóa ký cũ chưa bị bỏ")
	}
	work(machines[1:])
	lock(machines[2], "SOFT_LOCK")

	// 2. CA. Máy tắt lúc nãy giờ mới lên, phải đi qua cả ba bản.
	last := filepath.Join(filepath.Dir(dir), "k2")
	check(t, keys.Rotate(next, last, pass, "ca", time.Now()))
	e.useKeys(last)
	if string(e.keys.CA.Cert.Raw) == string(first.CA.Cert.Raw) {
		t.Fatal("CA chưa đổi")
	}
	if l := e.lag(); l.OldCertificate != fleet {
		t.Fatalf("vừa đổi CA: %+v", l)
	}
	work(machines)
	lock(machines[2], "UNLOCK")
	lock(asleep, "SOFT_LOCK")
	if l := e.lag(); l != (db.TrustLagRow{Devices: fleet}) {
		t.Fatalf("sau khi mọi máy theo kịp: %+v", l)
	}
	if _, known := asleep.id.SigningKeys[first.Command.KeyID()]; known {
		t.Error("máy vẫn tin khóa ký cũ")
	}

	// 3. Bỏ CA cũ: máy vẫn chạy, chứng chỉ của CA cũ hết giá trị.
	old := *asleep.id
	check(t, keys.RetireOld(last))
	e.useKeys(last)
	work(machines)
	csr, err := simagent.CSR(asleep.id.Key)
	check(t, err)
	stale, err := first.CA.IssueDevice(csr, uuid.MustParse(asleep.id.DeviceID), time.Now())
	check(t, err)
	old.Cert.Certificate, old.Cert.PrivateKey = [][]byte{stale.Raw, first.CA.Cert.Raw}, asleep.id.Key
	conn, err := asleep.target.Dial(&old)
	check(t, err)
	defer conn.Close()
	check(t, asleep.spool.Add("agent.started", "AGENT", "INFO", 0, nil))
	_, err = upload(e.ctx, conn, batch(t, asleep.spool, 1))
	wantCode(t, err, codes.Unavailable)
}
