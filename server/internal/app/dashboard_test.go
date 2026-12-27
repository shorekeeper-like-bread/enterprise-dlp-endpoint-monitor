package app_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/simagent"
)

const why = "Kiểm tra sự cố sao chép mã nguồn"

var reasonHeader = []string{"X-Access-Reason", url.PathEscape(why)}

func (c *client) ws() *websocket.Conn {
	c.e.Helper()
	u := "wss" + c.e.base[len("https"):] + "/ws/v1"
	conn, _, err := websocket.Dial(c.e.ctx, u, &websocket.DialOptions{HTTPClient: c.http, HTTPHeader: http.Header{"Origin": {c.e.base}}})
	check(c.e.T, err)
	c.e.Cleanup(func() { conn.CloseNow() })
	return conn
}

func subscribe(t *testing.T, c *websocket.Conn, topic string) {
	t.Helper()
	check(t, c.Write(t.Context(), websocket.MessageText, []byte(`{"type":"subscribe","topic":"`+topic+`"}`)))
}

type wsMessage struct {
	Topic, Type string
	Data        json.RawMessage
}

func next(t *testing.T, c *websocket.Conn, kind string, ok func(json.RawMessage) bool) json.RawMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for {
		_, raw, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("chờ tin %s: %v", kind, err)
		}
		var m wsMessage
		check(t, json.Unmarshal(raw, &m))
		if m.Type == kind && (ok == nil || ok(m.Data)) {
			return m.Data
		}
	}
}

func (e *env) store(id *simagent.Identity, stream string, add func(*simagent.Spool)) {
	e.Helper()
	s := simagent.NewSpool(id, stream)
	add(s)
	_, err := upload(e.ctx, e.dial(id), batch(e.T, s, 500))
	check(e.T, err)
}

// Ma trận 3.2 kiểm ở API: vai trò ngoài danh sách luôn nhận 403.
func TestPermissionMatrix(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	d, x := "/api/v1/devices/"+id.DeviceID, uuid.NewString()
	inv, web, resp, pol := "analyst responder auditor", "analyst responder", "responder", "policy_admin"
	all := "viewer analyst responder policy_admin auditor"
	cases := []struct{ method, path, roles string }{
		{"GET", "/api/v1/devices", all}, {"GET", d, all}, {"GET", "/api/v1/overview", all},
		{"GET", "/api/v1/audit-events", inv}, {"GET", "/api/v1/audit-events/export", inv}, {"GET", "/api/v1/audit-events/" + x, inv},
		{"GET", "/api/v1/audit-events/" + x + "/verify", inv}, {"GET", d + "/system-changes", inv}, {"GET", "/api/v1/audit-events?stream=WEB", web},
		{"GET", d + "/web-visits", web}, {"GET", "/api/v1/incidents", inv}, {"GET", "/api/v1/incidents/" + x, inv},
		{"PATCH", "/api/v1/incidents/" + x, web}, {"POST", "/api/v1/incidents/" + x + "/notes", web}, {"GET", "/api/v1/incidents/" + x + "/evidence", inv},
		{"GET", d + "/lock-commands", inv}, {"POST", d + "/lock-commands", resp}, {"POST", d + "/recovery-codes", resp},
		{"POST", "/api/v1/lock-commands/" + x + "/cancel", resp}, {"POST", "/api/v1/lock-approvals", resp},
		{"POST", d + "/approve", pol}, {"POST", d + "/retire", pol}, {"POST", "/api/v1/employees", pol}, {"POST", "/api/v1/enrollment-tokens", pol},
		{"GET", "/api/v1/rules", inv + " policy_admin"}, {"GET", "/api/v1/rules/R-GIT-01", inv + " policy_admin"}, {"POST", "/api/v1/rules", pol},
		{"GET", "/api/v1/policy-bundles", inv + " policy_admin"}, {"POST", "/api/v1/policy-bundles", pol}, {"PATCH", "/api/v1/policy-bundles/1", pol},
		{"POST", "/api/v1/fleet-alerts/" + x + "/ack", "responder policy_admin"},
		{"GET", "/api/v1/releases", inv + " policy_admin"}, {"PATCH", "/api/v1/releases/0.0.1", pol}, {"POST", d + "/uninstall-tokens", pol},
		{"POST", d + "/uninstall-permission", pol}, {"DELETE", d + "/uninstall-permission", pol},
		{"GET", "/api/v1/admin-actions", "auditor"},
	}
	for _, role := range strings.Fields(all) {
		c := e.login(role)
		for _, tc := range cases {
			allowed := slices.Contains(strings.Fields(tc.roles), role)
			if code := c.call(tc.method, tc.path, map[string]any{}, nil, reasonHeader...); (code != 403) != allowed {
				t.Errorf("%s %s %s: %d, được phép = %v", role, tc.method, tc.path, code, allowed)
			}
		}
		conn := c.ws()
		for topic, roles := range map[string]string{"fleet": all, "device:" + id.DeviceID: inv, "lock:" + x: inv} {
			subscribe(t, conn, topic)
			want := "error"
			if slices.Contains(strings.Fields(roles), role) {
				want = "subscribed"
			}
			next(t, conn, want, nil)
		}
		conn.CloseNow()
	}
}

func TestLiveMode(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	var title atomic.Value
	title.Store("main.rs - payment-core")
	changed, modes := make(chan struct{}, 1), make(chan bool, 8)
	beater := &simagent.Beater{Every: 200 * time.Millisecond, Changed: changed, OnMode: func(on bool) { modes <- on }, Live: func() *dlpv1.LiveActivity {
		return &dlpv1.LiveActivity{SessionState: "active", Foreground: &dlpv1.ForegroundApp{ProcessName: "Code.exe", WindowTitle: title.Load().(string)}}
	}}
	go beater.Serve(e.ctx, conn)

	viewer := e.login("viewer").ws()
	subscribe(t, viewer, "fleet")
	next(t, viewer, "devices", func(raw json.RawMessage) bool {
		if strings.Contains(string(raw), "Code.exe") {
			t.Error("viewer không được thấy ứng dụng đang dùng")
		}
		return strings.Contains(string(raw), id.DeviceID)
	})
	select {
	case <-modes:
		t.Fatal("agent vào live khi chưa ai mở trang chi tiết")
	default:
	}

	analyst := e.login("analyst")
	page := analyst.ws()
	subscribe(t, page, "device:"+id.DeviceID)
	if on := <-modes; !on {
		t.Fatal("agent phải vào chế độ live")
	}
	next(t, page, "telemetry", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "payment-core") })
	time.Sleep(900 * time.Millisecond)
	title.Store("<img src=x onerror=alert(1)>")
	began := time.Now()
	changed <- struct{}{}
	next(t, page, "telemetry", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "onerror") })
	t.Logf("đổi cửa sổ tới dashboard: %v", time.Since(began))

	e.store(id, chain.StreamSecurity, func(s *simagent.Spool) { addFiles(t, s, 3) })
	next(t, page, "events", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "file.created") })
	e.store(id, chain.StreamWeb, func(s *simagent.Spool) {
		check(t, s.Add("web.visit", "WEB_ACCESS", "INFO", 0, map[string]any{"host": "bi-mat.example", "visit_count": 1}))
	})
	e.store2(id, t)
	next(t, page, "events", func(raw json.RawMessage) bool {
		if strings.Contains(string(raw), "bi-mat.example") {
			t.Error("nhật ký web không được đi qua kênh live")
		}
		return strings.Contains(string(raw), "usb.connected")
	})

	page.Close(websocket.StatusNormalClosure, "")
	select {
	case on := <-modes:
		if on {
			t.Error("agent phải rời chế độ live")
		}
	case <-time.After(5 * time.Second):
		t.Error("đóng trang mà agent còn ở chế độ live")
	}
	if n := e.actions("device.view_live"); n != 1 {
		t.Errorf("device.view_live = %d", n)
	}
}

// store2 nối tiếp chuỗi SECURITY đã có 3 event.
func (e *env) store2(id *simagent.Identity, t *testing.T) {
	s := simagent.NewSpool(id, chain.StreamSecurity)
	var seq uint64
	var head []byte
	check(t, e.owner.QueryRow(e.ctx, "SELECT last_seq, head_hash FROM audit_chain_heads WHERE device_id = $1 AND stream = 'SECURITY'", id.DeviceID).Scan(&seq, &head))
	s.Resume(seq, head)
	check(t, s.Add("usb.connected", "USB", "INFO", 0, map[string]any{"volume": "E:"}))
	_, err := upload(e.ctx, e.dial(id), batch(t, s, 10))
	check(t, err)
}

func (e *env) actions(name string) (n int) {
	e.Helper()
	check(e.T, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM admin_actions WHERE action = $1", name).Scan(&n))
	return n
}

func TestWebSocketRejectsStrangers(t *testing.T) {
	e := newEnv(t)
	c := e.login("analyst")
	u := "wss" + e.base[len("https"):] + "/ws/v1"
	for name, h := range map[string]http.Header{"site khác": {"Origin": {"https://evil.example"}}, "thiếu Origin": {}} {
		if _, res, err := websocket.Dial(e.ctx, u, &websocket.DialOptions{HTTPClient: c.http, HTTPHeader: h}); err == nil || res == nil || res.StatusCode != 403 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, res, err := websocket.Dial(e.ctx, u, &websocket.DialOptions{HTTPClient: e.browser().http, HTTPHeader: http.Header{"Origin": {e.base}}}); err == nil || res.StatusCode != 401 {
		t.Errorf("chưa đăng nhập: %v", err)
	}
}

type events struct {
	Items []struct {
		EventID   string `json:"event_id"`
		EventType string `json:"event_type"`
		Seq       int64
	}
	NextCursor string `json:"next_cursor"`
	Summary    []struct {
		Category string
		Visits   int
	}
}

func TestAuditExplorer(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	other, _ := e.device()
	e.store(id, chain.StreamSecurity, func(s *simagent.Spool) {
		addFiles(t, s, 450)
		check(t, s.Add("git.push", "GIT", "CRITICAL", 90, map[string]any{"remote": "github.com/ca-nhan/payment_core", "note": "100%"}))
		check(t, s.Add("file.created", "FILE", "INFO", 0, map[string]any{"path": `=cmd|' /C calc'!A0`}))
		check(t, s.Add("system.service", "SYSTEM_CHANGE", "WARNING", 30, map[string]any{"group": "services", "name": "AnyDesk"}))
	})
	e.store(other, chain.StreamSecurity, func(s *simagent.Spool) { addFiles(t, s, 5) })
	e.store(id, chain.StreamWeb, func(s *simagent.Spool) {
		check(t, s.Add("web.visit", "WEB_ACCESS", "INFO", 0, map[string]any{"host": "chatgpt.com", "site_category": "ai", "visit_count": 7}))
	})
	c := e.login("analyst")

	// Cursor đi hết 458 dòng, không trùng không sót.
	seen, cursor := map[string]bool{}, ""
	for {
		var p events
		if code := c.call("GET", "/api/v1/audit-events?cursor="+cursor, nil, &p); code != 200 {
			t.Fatal(code)
		}
		for _, i := range p.Items {
			seen[i.EventID] = true
		}
		if cursor = p.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 458 {
		t.Errorf("đi hết trang thấy %d event, cần 458", len(seen))
	}
	count := func(query string) int {
		t.Helper()
		var p events
		if code := c.call("GET", "/api/v1/audit-events?"+query, nil, &p, reasonHeader...); code != 200 {
			t.Fatalf("%s: %d", query, code)
		}
		return len(p.Items)
	}
	for query, want := range map[string]int{
		"q=payment_core": 1, "q=paymentXcore": 0, "q=" + url.QueryEscape("100%"): 1, "min_severity=2": 1, "category=GIT&category=SYSTEM_CHANGE": 2,
		"device_id=" + other.DeviceID: 5, "stream=WEB": 1, "stream=WEB&q=chatgpt": 1, "to=2020-01-01T00:00:00Z": 0,
	} {
		if n := count(query); n != want {
			t.Errorf("%s: %d dòng, cần %d", query, n, want)
		}
	}
	var owner string
	check(t, e.owner.QueryRow(e.ctx, "SELECT owner_user_id FROM devices WHERE id = $1", other.DeviceID).Scan(&owner))
	if n := count("user_id=" + owner); n != 5 {
		t.Errorf("lọc theo nhân viên: %d", n)
	}
	for _, bad := range []string{"q=ab", "from=hom-qua", "device_id=x", "stream=X", "min_severity=9", "cursor=zzz", "q=" + "%00abc"} {
		if code := c.call("GET", "/api/v1/audit-events?"+bad, nil, nil); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}

	var web, sys events
	if code := c.call("GET", "/api/v1/devices/"+id.DeviceID+"/web-visits", nil, nil); code != 400 {
		t.Errorf("xem web không lý do: %d", code)
	}
	c.call("GET", "/api/v1/devices/"+id.DeviceID+"/web-visits", nil, &web, reasonHeader...)
	if len(web.Items) != 1 || len(web.Summary) != 1 || web.Summary[0].Category != "ai" || web.Summary[0].Visits != 7 {
		t.Errorf("nhật ký web: %+v", web)
	}
	c.call("GET", "/api/v1/devices/"+id.DeviceID+"/system-changes?group=services", nil, &sys)
	if len(sys.Items) != 1 {
		t.Errorf("thay đổi hệ thống: %d", len(sys.Items))
	}
	if code := c.call("GET", "/api/v1/audit-events/"+web.Items[0].EventID, nil, nil); code != 400 {
		t.Errorf("mở event web không lý do: %d", code)
	}

	// Mọi lượt xem web, tìm và xuất đều có trong nhật ký quản trị, kèm lý do.
	var reasons int
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM admin_actions WHERE action = 'device.view_web' AND reason = $1", why).Scan(&reasons))
	if reasons != 1 || e.actions("audit.search") < 10 {
		t.Errorf("nhật ký: view_web = %d, search = %d", reasons, e.actions("audit.search"))
	}
	body := c.download("/api/v1/audit-events/export?category=FILE")
	if !strings.Contains(body, "'=cmd") && strings.Contains(body, ",=cmd") {
		t.Error("CSV còn ô bắt đầu bằng dấu =")
	}
	if n := strings.Count(body, "\n"); n != 457 || e.actions("audit.export") != 1 {
		t.Errorf("CSV %d dòng", n)
	}
}

func (c *client) download(path string) string {
	c.e.Helper()
	res, err := c.http.Get(c.e.base + path)
	check(c.e.T, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	check(c.e.T, err)
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment") {
		c.e.Fatalf("%s: %d", path, res.StatusCode)
	}
	return string(raw)
}

func TestVerifySingleEvent(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	e.store(id, chain.StreamSecurity, func(s *simagent.Spool) {
		addFiles(t, s, 3)
		s.AddTombstone(chain.PayloadHash([]byte("mất")))
		addFiles(t, s, 2)
	})
	c := e.login("auditor")
	var p events
	c.call("GET", "/api/v1/audit-events", nil, &p)
	report := func(seq int64) (r struct{ Valid, Content, Previous, Batch, Signature bool }) {
		for _, i := range p.Items {
			if i.Seq == seq {
				c.call("GET", "/api/v1/audit-events/"+i.EventID+"/verify", nil, &r)
			}
		}
		return r
	}
	for seq := range int64(6) {
		if r := report(seq + 1); !r.Valid {
			t.Errorf("seq %d phải hợp lệ: %+v", seq+1, r)
		}
	}
	tamper := func(sql string) {
		_, err := e.owner.Exec(e.ctx, "ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only; "+sql)
		check(t, err)
	}
	tamper(`UPDATE audit_logs SET details = '{"path":"sach"}' WHERE seq = 2`)
	if r := report(2); r.Valid || r.Content || !r.Batch {
		t.Errorf("sửa cột tra cứu: %+v", r)
	}
	tamper(`UPDATE audit_logs SET payload_raw = 'x' WHERE seq = 5`)
	if r := report(3); r.Valid || !r.Content || r.Batch {
		t.Errorf("event sau bị sửa thì không nối được tới chữ ký: %+v", r)
	}
	if r := report(6); !r.Valid {
		t.Errorf("event sau chỗ bị sửa vẫn nối được tới chữ ký: %+v", r)
	}
}

func TestIncidentWorkflow(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	e.store(id, chain.StreamSecurity, func(s *simagent.Spool) { addFiles(t, s, 4) })
	inc := uuid.NewString()
	_, err := e.owner.Exec(e.ctx, "INSERT INTO incidents (id, device_id, max_score, rule_ids, summary) VALUES ($1, $2, 94, '{R-USB-01}', 'Sao chép mã nguồn ra USB')", inc, id.DeviceID)
	check(t, err)
	c := e.login("analyst")
	path := "/api/v1/incidents/" + inc
	if code := c.call("PATCH", path, map[string]any{"status": "false_positive"}, nil); code != 400 {
		t.Errorf("đóng sự cố không kết luận: %d", code)
	}
	if code := c.call("POST", path+"/notes", map[string]any{"body": "Đã gọi nhân viên"}, nil); code != 200 {
		t.Errorf("ghi chú: %d", code)
	}
	z, err := zip.NewReader(bytes.NewReader([]byte(c.download(path+"/evidence"))), int64(len(c.download(path+"/evidence"))))
	check(t, err)
	var names []string
	for _, f := range z.File {
		names = append(names, f.Name)
		if f.Name == "events.jsonl" {
			r, _ := f.Open()
			raw, _ := io.ReadAll(r)
			if n := strings.Count(string(raw), "payload_base64"); n != 4 {
				t.Errorf("gói bằng chứng có %d event", n)
			}
		}
	}
	if len(names) != 7 || e.actions("incident.export") != 2 {
		t.Errorf("gói bằng chứng: %v", names)
	}
	if code := c.call("PATCH", path, map[string]any{"status": "false_positive", "resolution": "Nhân viên sao lưu theo yêu cầu"}, nil); code != 204 {
		t.Errorf("báo giả: %d", code)
	}
	var list struct{ Items []struct{ ID, Status string } }
	c.call("GET", "/api/v1/incidents", nil, &list)
	if len(list.Items) != 0 {
		t.Error("sự cố đã đóng còn trong danh sách mở")
	}
	c.call("GET", "/api/v1/incidents?status=all", nil, &list)
	if len(list.Items) != 1 || list.Items[0].Status != "false_positive" {
		t.Errorf("sự cố: %+v", list.Items)
	}
}

func TestRecoveryCode(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	c := e.login("responder")
	var out struct{ Code string }
	path := "/api/v1/devices/" + id.DeviceID + "/recovery-codes"
	if code := c.call("POST", path, map[string]any{"challenge": "7k3q-m9tx", "reason": why}, &out); code != 200 {
		t.Fatal(code)
	}
	if want := chain.UnlockCode(id.RecoveryKey, id.DeviceID, "7K3QM9TX"); out.Code != want {
		t.Errorf("mã %s, máy chờ %s", out.Code, want)
	}
	if code := c.call("POST", path, map[string]any{"challenge": "7K3Q", "reason": why}, nil); code != 400 {
		t.Errorf("mã thử thách thiếu ký tự: %d", code)
	}
	var stored int
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM recovery_code_issues WHERE device_id = $1", id.DeviceID).Scan(&stored))
	if stored != 1 || e.actions("device.recovery_code") != 1 {
		t.Error("việc cấp mã phải được ghi lại")
	}
}

func TestFifthLockNeedsSecondResponder(t *testing.T) {
	e := newEnv(t)
	c, boss := e.login("responder"), e.login("responder")
	lock := func(device string) int {
		return c.call("POST", "/api/v1/devices/"+device+"/lock-commands", map[string]any{"action": "SOFT_LOCK", "reason": why}, nil, "Idempotency-Key", uuid.NewString())
	}
	var ids []string
	for range 5 {
		id, _ := e.device()
		ids = append(ids, id.DeviceID)
	}
	for _, id := range ids[:4] {
		if code := lock(id); code != 200 {
			t.Fatal(code)
		}
	}
	if a, b := lock(ids[0]), lock(ids[4]); a != 200 || b != 403 {
		t.Errorf("khóa lại máy cũ %d, máy thứ 5 %d", a, b)
	}
	var me struct {
		UserID string `json:"user_id"`
	}
	c.call("GET", "/api/v1/me", nil, &me)
	approve := map[string]any{"requested_for": me.UserID, "reason": why}
	if code := c.call("POST", "/api/v1/lock-approvals", approve, nil); code != 400 {
		t.Errorf("tự duyệt: %d", code)
	}
	if code := boss.call("POST", "/api/v1/lock-approvals", approve, nil); code != 200 {
		t.Errorf("duyệt: %d", code)
	}
	if code := lock(ids[4]); code != 200 {
		t.Errorf("khóa sau khi duyệt: %d", code)
	}
}
