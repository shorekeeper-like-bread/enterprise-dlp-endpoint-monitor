package app_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/simagent"
)

// Server nhúng bản sao của luật mặc định; agent nhúng bản gốc.
func TestDefaultsMatchAgent(t *testing.T) {
	for _, name := range []string{"default-rules.json", "default-policy.json"} {
		a, err := os.ReadFile("../../../shared-proto/rules/" + name)
		check(t, err)
		b, err := os.ReadFile("../policy/" + name)
		check(t, err)
		if !bytes.Equal(a, b) {
			t.Errorf("%s lệch bản gốc; chạy: python scripts/dev.py gen", name)
		}
	}
}

type bundles struct {
	Version  int64
	Settings map[string]any
	Items    []struct {
		Version, Devices int64
		RolloutPct       int `json:"rollout_pct"`
	}
}

func (c *client) rule(id string) (r map[string]any) {
	c.e.Helper()
	var l struct{ Items []map[string]any }
	c.call("GET", "/api/v1/rules", nil, &l)
	for _, r := range l.Items {
		if r["rule_id"] == id {
			return r
		}
	}
	return nil
}

// save sửa một luật như form trên dashboard: gửi lại đúng các trường của Rule.
func (c *client) save(id string, change map[string]any) int {
	c.e.Helper()
	cur, body := c.rule(id), map[string]any{"rule_id": id, "version": 0}
	for _, k := range []string{"version", "mode", "on", "when", "unless", "base", "confirmed_exfil", "message"} {
		if v, ok := cur[k]; ok {
			body[k] = v
		}
	}
	for k, v := range change {
		body[k] = v
	}
	return c.call("POST", "/api/v1/rules", map[string]any{"rule": body, "reason": "Điều chỉnh theo kết quả chạy thử"}, nil)
}

func (c *client) publish(pct int, change func(map[string]any)) int {
	c.e.Helper()
	var b bundles
	c.call("GET", "/api/v1/policy-bundles", nil, &b)
	if change != nil {
		change(b.Settings)
	}
	return c.call("POST", "/api/v1/policy-bundles", map[string]any{"base_version": b.Version, "settings": b.Settings, "rollout_pct": pct, "reason": "Phát hành policy thử nghiệm"}, nil)
}

func autoLock(s map[string]any) {
	s["auto_lock"] = map[string]any{"auto_lock": true, "auto_hard": false}
	s["isolation"].(map[string]any)["contact"] = "Hotline 1900"
}

// backdate giả như mọi luật đã chạy thử đủ 14 ngày.
func (e *env) backdate() {
	_, err := e.owner.Exec(e.ctx, "UPDATE dlp_rules SET created_at = created_at - interval '15 days'")
	check(e.T, err)
}

type signedBundle struct {
	Version  int64
	Rules    []policy.Rule
	AutoLock policy.AutoLock `json:"auto_lock"`
}

func (e *env) bundle(id *simagent.Identity, conn grpc.ClientConnInterface, have uint64) *signedBundle {
	e.Helper()
	res, err := dlpv1.NewPolicyClient(conn).GetBundle(e.ctx, &dlpv1.GetBundleRequest{CurrentVersion: have})
	check(e.T, err)
	if res.Bundle == nil {
		return nil
	}
	if !ed25519.Verify(id.SigningKeys[res.Bundle.KeyId], append([]byte("dlp-policy-v1\n"), res.Bundle.Payload...), res.Bundle.Signature) {
		e.Fatal("chữ ký policy sai")
	}
	var b signedBundle
	check(e.T, json.Unmarshal(res.Bundle.Payload, &b))
	return &b
}

func (b *signedBundle) mode(id string) string {
	for _, r := range b.Rules {
		if r.RuleID == id {
			return r.Mode
		}
	}
	return ""
}

func TestRulesAndBundles(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	c := e.login("policy_admin")
	if r := c.rule("R-GIT-01"); r["mode"] != "observe" || r["blocker"] == "" {
		t.Fatalf("luật mặc định: %v", r)
	}
	if e.bundle(id, conn, 0) != nil {
		t.Error("chưa phát hành thì agent dùng bản mặc định của nó")
	}
	enforce := map[string]any{"mode": "enforce"}
	for name, tc := range map[string]struct {
		id     string
		change map[string]any
		want   int
	}{
		"chưa đủ 14 ngày":         {"R-GIT-01", enforce, 400},
		"bản cũ":                  {"R-GIT-01", map[string]any{"version": 7}, 409},
		"phép so lạ":              {"R-GIT-01", map[string]any{"when": map[string]any{"field": "a", "regex": "x"}}, 400},
		"danh sách không có":      {"R-GIT-01", map[string]any{"when": map[string]any{"field": "a", "in_list": "x"}}, 400},
		"điểm quá lớn":            {"R-GIT-01", map[string]any{"base": 101}, 400},
		"luật của server":         {"R-OPS-02", map[string]any{"mode": "observe", "on": []string{"a.b"}, "base": 5, "message": "Không cho sửa"}, 400},
		"luật mới đòi enforce":    {"R-NEW-01", map[string]any{"mode": "enforce", "on": []string{"git.push"}, "base": 5, "message": "Luật mới"}, 400},
		"luật mới theo dõi trước": {"R-NEW-02", map[string]any{"mode": "observe", "on": []string{"git.push"}, "base": 5, "message": "Luật mới"}, 200},
	} {
		if code := c.save(tc.id, tc.change); code != tc.want {
			t.Errorf("%s: %d, muốn %d", name, code, tc.want)
		}
	}
	e.backdate()
	if code := c.save("R-GIT-01", map[string]any{"mode": "enforce", "base": 70}); code != 400 {
		t.Errorf("đổi điều kiện cùng lúc bật khóa: %d", code)
	}
	if code := c.save("R-GIT-01", enforce); code != 200 {
		t.Errorf("bật khóa sau 14 ngày: %d", code)
	}
	// Có một lần báo giả nghiêm trọng thì không được bật.
	_, err := e.owner.Exec(e.ctx, `INSERT INTO incidents (id, device_id, max_score, rule_ids, status) VALUES ($1, $2, 90, '{R-USB-01}', 'false_positive')`, uuid.New(), id.DeviceID)
	check(t, err)
	if code := c.save("R-USB-01", enforce); code != 400 {
		t.Errorf("luật từng suýt khóa nhầm: %d", code)
	}

	if code := c.publish(100, func(s map[string]any) { s["auto_lock"] = map[string]any{"auto_lock": true, "auto_hard": false} }); code != 400 {
		t.Errorf("tự khóa mà không có số liên hệ: %d", code)
	}
	if code := c.publish(100, func(s map[string]any) { s["isolation"].(map[string]any)["internal_cidrs"] = []string{"0.0.0.0/0"} }); code != 400 {
		t.Errorf("dải mạng mở toang: %d", code)
	}
	exception := func(days int) func(map[string]any) {
		return func(s map[string]any) {
			s["exceptions"] = []any{map[string]any{"list": "usb_allow_serials", "value": "USB1", "reason": "Bàn giao cho đối tác", "expires_at": time.Now().AddDate(0, 0, days)}}
		}
	}
	if code := c.publish(100, exception(91)); code != 400 {
		t.Errorf("ngoại lệ quá 90 ngày: %d", code)
	}

	beats := make(chan struct{}, 1)
	stream, err := dlpv1.NewTelemetryClient(conn).Stream(e.ctx)
	check(t, err)
	check(t, stream.Send(&dlpv1.AgentTelemetry{Heartbeat: &dlpv1.Heartbeat{AgentVersion: "x"}}))
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				return
			}
			if m.GetPolicyChanged() != nil {
				beats <- struct{}{}
			}
		}
	}()
	eventually(t, "nhịp đầu", func() bool {
		var n int
		check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM devices WHERE last_seen_at IS NOT NULL").Scan(&n))
		return n == 1
	})
	if code := c.publish(100, func(s map[string]any) { autoLock(s); exception(30)(s) }); code != 200 {
		t.Fatalf("phát hành: %d", code)
	}
	select {
	case <-beats:
	case <-time.After(5 * time.Second):
		t.Error("máy đang nối phải được báo có policy mới")
	}
	b := e.bundle(id, conn, 0)
	if b == nil || b.Version != 1 || b.mode("R-GIT-01") != "enforce" || b.mode("R-NEW-02") != "observe" || !b.AutoLock.AutoLock {
		t.Fatalf("gói nhận được: %+v", b)
	}
	if e.bundle(id, conn, 1) != nil {
		t.Error("đã có bản mới nhất thì không gửi lại")
	}
	// Gói thử ở 1% máy: máy ngoài nhóm giữ bản cũ, mở rộng ra mới nhận.
	if code := c.publish(1, nil); code != 200 {
		t.Fatalf("phát hành 1%%: %d", code)
	}
	got := 0
	for range 5 {
		other, oc := e.device()
		if b := e.bundle(other, oc, 0); b.Version == 2 {
			got++
		}
	}
	if got > 2 {
		t.Errorf("%d/5 máy nhận gói 1%%", got)
	}
	patch := map[string]any{"rollout_pct": 100, "reason": "Mở rộng ra toàn công ty"}
	if a, b := c.call("PATCH", "/api/v1/policy-bundles/1", patch, nil), c.call("PATCH", "/api/v1/policy-bundles/2", patch, nil); a != 409 || b != 204 {
		t.Errorf("đổi tỷ lệ: %d %d", a, b)
	}
	if b := e.bundle(id, conn, 1); b == nil || b.Version != 2 {
		t.Errorf("sau khi mở rộng: %+v", b)
	}
	if r := e.verify(); len(r.Problems) != 0 {
		t.Errorf("chuỗi hash: %v", r.Problems)
	}
}

// Luật sai tự khóa hàng loạt: máy thứ tư (quá 3 máy) phải làm cầu dao ngắt, và gói thử dở không lọt ra cả fleet.
func TestBreakerStopsRunawayRule(t *testing.T) {
	e := newEnv(t)
	c := e.login("policy_admin")
	type machine struct {
		id    *simagent.Identity
		conn  *grpc.ClientConn
		spool *simagent.Spool
	}
	fleet := make([]machine, 20)
	for i := range fleet {
		id, conn := e.device()
		fleet[i] = machine{id, conn, simagent.NewSpool(id, chain.StreamSecurity)}
	}
	e.backdate()
	if code := c.save("R-GIT-01", map[string]any{"mode": "enforce"}); code != 200 {
		t.Fatalf("bật khóa: %d", code)
	}
	if code := c.publish(100, autoLock); code != 200 {
		t.Fatalf("phát hành: %d", code)
	}
	version := c.rule("R-GIT-01")["version"]
	// Bản nháp ở 1% máy, không được đi theo gói khẩn.
	if a, b := c.save("R-GIT-02", map[string]any{"base": 99}), c.publish(1, nil); a != 200 || b != 200 {
		t.Fatalf("bản nháp: %d %d", a, b)
	}

	locks := func(m machine, v any) {
		check(t, m.spool.Add("lock.auto_locked", "LOCK_ACTION", "CRITICAL", 90, map[string]any{
			"state": "SOFT_LOCKED", "lock_id": uuid.NewString(), "risk_score": 90, "incident_id": uuid.NewString(),
			"rules": []any{map[string]any{"rule_id": "R-GIT-01", "version": v}}, "steps": []any{map[string]any{"name": "lock_desktop", "status": "ok"}},
		}))
		b, err := m.spool.Batch(10)
		check(t, err)
		last, err := upload(e.ctx, m.conn, b)
		check(t, err)
		check(t, m.spool.Ack(last))
	}
	alerts := func() []any {
		var o struct{ Alerts []any }
		c.call("GET", "/api/v1/overview", nil, &o)
		return o.Alerts
	}
	for i := range 3 {
		locks(fleet[i], version)
		locks(fleet[i], version) // một máy khóa nhiều lần vẫn tính là một
	}
	if n := e.actions("policy.breaker"); n != 0 {
		t.Fatal("ba máy chưa vượt ngưỡng")
	}
	locks(fleet[3], version)
	if n := e.actions("policy.breaker"); n != 1 {
		t.Fatalf("máy thứ tư phải ngắt cầu dao, có %d lần", n)
	}
	for i, m := range fleet {
		b := e.bundle(m.id, m.conn, 0)
		if b.Version != 3 || b.mode("R-GIT-01") != "observe" {
			t.Fatalf("máy %d: bản %d, chế độ %s", i, b.Version, b.mode("R-GIT-01"))
		}
		for _, r := range b.Rules {
			if r.RuleID == "R-GIT-02" && r.Base == 99 {
				t.Fatal("gói khẩn mang theo luật đang thử ở 1% máy")
			}
		}
	}
	locks(fleet[4], version)
	if n := e.actions("policy.breaker"); n != 1 {
		t.Error("lần khóa đến muộn không được ngắt lần nữa")
	}
	if r := c.rule("R-GIT-01"); r["mode"] != "observe" {
		t.Errorf("luật trên dashboard: %v", r["mode"])
	}
	l := alerts()
	if len(l) != 1 || !strings.Contains(l[0].(map[string]any)["summary"].(string), "R-GIT-01") {
		t.Fatalf("báo động: %v", l)
	}
	if code := c.call("POST", "/api/v1/fleet-alerts/"+l[0].(map[string]any)["id"].(string)+"/ack", nil, nil); code != 204 {
		t.Errorf("nhận xử lý: %d", code)
	}
	if l := alerts(); len(l) != 0 {
		t.Errorf("báo động còn: %v", l)
	}
	var history []struct{ Origin string }
	var body struct{ Items []json.RawMessage }
	e.login("responder").call("GET", "/api/v1/devices/"+fleet[0].id.DeviceID+"/lock-commands", nil, &body)
	for _, raw := range body.Items {
		var h struct{ Origin string }
		check(t, json.Unmarshal(raw, &h))
		history = append(history, h)
	}
	if len(history) != 2 || history[0].Origin != "agent_local" {
		t.Errorf("lịch sử khóa: %+v", history)
	}
	if r := e.verify(); len(r.Problems) != 0 {
		t.Errorf("chuỗi hash: %v", r.Problems)
	}
}
