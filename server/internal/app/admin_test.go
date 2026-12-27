package app_test

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/simagent"
)

type lock struct {
	ID    string
	State string
}

func (c *client) lock(device, action string) (l lock) {
	c.e.Helper()
	if code := c.call("POST", "/api/v1/devices/"+device+"/lock-commands", map[string]any{"action": action, "reason": "Điều tra sao chép mã nguồn"}, &l,
		"Idempotency-Key", uuid.NewString()); code != 200 {
		c.e.Fatalf("%s: %d", action, code)
	}
	return l
}

func (c *client) state(l lock) string {
	c.e.Helper()
	c.call("GET", "/api/v1/lock-commands/"+l.ID, nil, &l)
	return l.State
}

func (e *env) lockState(device string) (s string) {
	e.Helper()
	check(e.T, e.owner.QueryRow(e.ctx, "SELECT lock_state FROM devices WHERE id = $1", device).Scan(&s))
	return s
}

func TestLockCommandLifecycle(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	c := e.login("responder")
	locker := &simagent.Locker{ID: id}

	// Máy offline: lệnh nằm chờ, UI không được thấy APPLIED.
	pending := c.lock(id.DeviceID, "SOFT_LOCK")
	if pending.State != "PENDING" {
		t.Errorf("state = %s", pending.State)
	}
	ctx, disconnect := context.WithCancel(e.ctx)
	served := make(chan error, 1)
	go func() { served <- locker.Serve(ctx, conn, nil) }()
	eventually(t, "lệnh chờ được áp", func() bool { return c.state(pending) == "APPLIED" })
	if s := e.lockState(id.DeviceID); s != "SOFT_LOCKED" {
		t.Errorf("lock_state = %s", s)
	}

	// Máy online: đo từ lúc gọi API tới khi server có ACK.
	var took []time.Duration
	for i := range 20 {
		action := []string{"UNLOCK", "HARD_ISOLATE"}[i%2]
		began := time.Now()
		l := c.lock(id.DeviceID, action)
		eventually(t, action, func() bool { return c.state(l) == "APPLIED" })
		took = append(took, time.Since(began))
	}
	slices.Sort(took)
	t.Logf("khóa online p95 = %v", took[18])
	if took[18] > 2*time.Second {
		t.Error("vượt 2 giây")
	}

	// Server khởi động lại giữa chừng: lệnh nằm trong DB nên không mất.
	disconnect()
	<-served
	afterRestart := c.lock(id.DeviceID, "UNLOCK")
	agentAddr, httpAddr := e.target.Addr, e.base[len("https://"):]
	e.stop()
	e.start(agentAddr, httpAddr)
	ctx, disconnect = context.WithCancel(e.ctx)
	defer disconnect()
	go func() {
		for ctx.Err() == nil {
			locker.Serve(ctx, conn, nil)
			time.Sleep(50 * time.Millisecond)
		}
	}()
	eventually(t, "lệnh sau khi khởi động lại", func() bool { return c.state(afterRestart) == "APPLIED" })
	if s := e.lockState(id.DeviceID); s != "UNLOCKED" {
		t.Errorf("lock_state = %s", s)
	}
	if code := c.call("POST", "/api/v1/devices/"+id.DeviceID+"/lock-commands", map[string]any{"action": "UNLOCK", "reason": "Không có gì để mở"}, nil,
		"Idempotency-Key", uuid.NewString()); code != 409 {
		t.Errorf("mở khóa máy không khóa: %d", code)
	}
	if r := e.verify(); len(r.Problems) != 0 {
		t.Errorf("verify: %v", r.Problems)
	}
}

func TestOfflineUnlockSupersedesOldLocks(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	c := e.login("responder")
	old := c.lock(id.DeviceID, "HARD_ISOLATE")
	time.Sleep(300 * time.Millisecond)
	locker := &simagent.Locker{ID: id, UnlockedAt: time.Now()}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	applied := make(chan string, 4)
	go locker.Serve(ctx, conn, func(c *simagent.Command) { applied <- c.CommandID })
	eventually(t, "lệnh cũ bị thay thế", func() bool { return c.state(old) == "SUPERSEDED" })
	fresh := c.lock(id.DeviceID, "SOFT_LOCK")
	if got := <-applied; got != fresh.ID {
		t.Errorf("máy áp lệnh %s, cần %s", got, fresh.ID)
	}
}

func TestAgentRejectsBadCommands(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	other, _ := e.device()
	c := e.login("responder")
	l := c.lock(id.DeviceID, "SOFT_LOCK")
	cmd, err := e.q.GetLockCommand(e.ctx, uuid.MustParse(l.ID))
	check(t, err)
	env := &dlpv1.SignedEnvelope{Payload: cmd.SignedPayload, Signature: cmd.Signature, KeyId: *cmd.KeyID}
	locker := &simagent.Locker{ID: id}
	if _, err := locker.Verify(env, time.Now()); err != nil {
		t.Fatalf("lệnh đúng bị từ chối: %v", err)
	}
	reject := func(name string, l *simagent.Locker, env *dlpv1.SignedEnvelope, at time.Time) {
		t.Helper()
		if _, err := l.Verify(env, at); err == nil {
			t.Errorf("%s phải bị từ chối", name)
		}
	}
	reject("lệnh máy khác", &simagent.Locker{ID: other}, env, time.Now())
	reject("lệnh hết hạn", locker, env, time.Now().Add(8*24*time.Hour))
	reject("lệnh phát lại", &simagent.Locker{ID: id, LastSeq: 1}, env, time.Now())
	forged := &dlpv1.SignedEnvelope{Payload: append([]byte(" "), cmd.SignedPayload...), Signature: cmd.Signature, KeyId: *cmd.KeyID}
	reject("payload bị sửa", locker, forged, time.Now())
	canonical, err := chain.Canonical(jsonRaw(cmd.SignedPayload))
	check(t, err)
	if string(canonical) != string(cmd.SignedPayload) {
		t.Error("payload lệnh chưa ở dạng chuẩn hóa")
	}
}

type jsonRaw []byte

func (j jsonRaw) MarshalJSON() ([]byte, error) { return j, nil }

func TestRolesStepUpAndCSRF(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	path := "/api/v1/devices/" + id.DeviceID + "/lock-commands"
	body := map[string]any{"action": "SOFT_LOCK", "reason": "Điều tra sao chép mã nguồn"}
	key := uuid.NewString()

	for _, role := range []string{"viewer", "analyst", "policy_admin", "auditor"} {
		if code := e.login(role).call("POST", path, body, nil, "Idempotency-Key", key); code != 403 {
			t.Errorf("%s khóa máy: %d", role, code)
		}
	}
	c := e.login("responder")
	if code := c.call("POST", path, body, nil, "Idempotency-Key", key, "X-CSRF-Token", "sai"); code != 403 {
		t.Errorf("sai CSRF token: %d", code)
	}
	if code := c.call("POST", path, body, nil, "Idempotency-Key", key, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Errorf("yêu cầu từ site khác: %d", code)
	}
	if code := c.call("POST", path, map[string]any{"action": "SOFT_LOCK", "reason": "  ngắn  "}, nil, "Idempotency-Key", key); code != 400 {
		t.Errorf("lý do quá ngắn: %d", code)
	}
	if code := c.call("POST", path, body, nil); code != 400 {
		t.Errorf("thiếu Idempotency-Key: %d", code)
	}
	var a, b lock
	c.call("POST", path, body, &a, "Idempotency-Key", key)
	c.call("POST", path, body, &b, "Idempotency-Key", key)
	if a.ID == "" || a.ID != b.ID {
		t.Errorf("bấm hai lần phải ra một lệnh: %q %q", a.ID, b.ID)
	}
	if code := c.call("POST", "/api/v1/lock-commands/"+a.ID+"/cancel", nil, nil); code != 204 || c.state(a) != "CANCELLED" {
		t.Errorf("hủy lệnh: %d", code)
	}
	if code := c.call("GET", "/api/v1/admin-actions", nil, nil); code != 403 {
		t.Errorf("responder xem nhật ký quản trị: %d", code)
	}

	// Xác thực đã quá 5 phút: đọc được, thao tác nhạy cảm thì không.
	e.idp.AuthTime = time.Now().Add(-6 * time.Minute)
	stale := e.login("responder")
	if code := stale.call("GET", "/api/v1/devices/"+id.DeviceID, nil, nil); code != 200 {
		t.Errorf("xem máy: %d", code)
	}
	if code := stale.call("POST", path, body, nil, "Idempotency-Key", uuid.NewString()); code != 403 {
		t.Errorf("khóa máy khi chưa xác thực lại: %d", code)
	}

	var log struct {
		Items []struct {
			Action   string
			TargetID string `json:"target_id"`
			Reason   *string
		}
	}
	e.login("auditor").call("GET", "/api/v1/admin-actions", nil, &log)
	count := map[string]int{}
	for _, a := range log.Items {
		if a.TargetID == id.DeviceID {
			count[a.Action]++
		}
		if a.Action == "device.soft_lock" && (a.Reason == nil || *a.Reason != body["reason"]) {
			t.Error("nhật ký thiếu lý do khóa")
		}
	}
	if count["device.soft_lock"] != 1 || count["device.view"] != 1 {
		t.Errorf("nhật ký quản trị = %v", count)
	}
	if code := e.browser().call("GET", "/api/v1/devices", nil, nil); code != 401 {
		t.Errorf("chưa đăng nhập: %d", code)
	}
}

func TestLoginRequiresMFAAndKnownAdmin(t *testing.T) {
	e := newEnv(t)
	try := func() int {
		c := e.browser()
		res, err := c.http.Get(e.base + "/auth/login")
		check(t, err)
		res.Body.Close()
		if me := c.call("GET", "/api/v1/me", nil, nil); (me == 200) != (res.StatusCode == 200) {
			t.Errorf("callback %d nhưng /me %d", res.StatusCode, me)
		}
		return res.StatusCode
	}
	e.idp.Subject = e.addAdmin("viewer")
	if code := try(); code != 200 {
		t.Errorf("đăng nhập hợp lệ: %d", code)
	}
	e.idp.AMR = []string{"pwd"}
	if code := try(); code != 403 {
		t.Errorf("chỉ có mật khẩu: %d", code)
	}
	e.idp.AMR, e.idp.Subject = []string{"webauthn"}, "nguoi-la"
	if code := try(); code != 403 {
		t.Errorf("người ngoài danh sách: %d", code)
	}
	res, err := e.browser().http.Get(e.base + "/auth/callback?state=x&code=y")
	check(t, err)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("callback không có cookie: %d", res.StatusCode)
	}
}

func TestAgentPortSurvivesIdPOutage(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	agentAddr, httpAddr := e.target.Addr, e.base[len("https://"):]
	e.stop()
	e.idp.Close()
	e.start(agentAddr, httpAddr)
	s := simagent.NewSpool(id, chain.StreamSecurity)
	addFiles(t, s, 1)
	b := batch(t, s, 1)
	eventually(t, "nhận log khi IdP hỏng", func() bool { _, err := upload(e.ctx, e.dial(id), b); return err == nil })
	res, err := e.browser().http.Get(e.base + "/auth/login")
	check(t, err)
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("đăng nhập khi IdP hỏng: %d", res.StatusCode)
	}
}

func TestNewCommandReplacesUndeliveredOnes(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	c := e.login("responder")
	soft, hard := c.lock(id.DeviceID, "SOFT_LOCK"), c.lock(id.DeviceID, "HARD_ISOLATE")
	if s := c.state(soft); s != "SUPERSEDED" {
		t.Fatalf("lệnh cũ là %s, cần SUPERSEDED", s)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	applied := make(chan string, 4)
	go (&simagent.Locker{ID: id}).Serve(ctx, conn, func(c *simagent.Command) { applied <- c.CommandID })
	if got := <-applied; got != hard.ID {
		t.Errorf("máy áp lệnh %s, cần %s", got, hard.ID)
	}
	eventually(t, "lệnh mới được áp", func() bool { return c.state(hard) == "APPLIED" })
}
