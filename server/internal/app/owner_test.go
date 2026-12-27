package app_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store/db"
)

// managed tạo chủ rồi trả trình duyệt của chủ, đã kích hoạt máy và đăng nhập bằng email.
func (e *env) managed() *client {
	e.Helper()
	id, role, email := uuid.New(), "owner", "chu@congty.vn"
	check(e.T, e.q.CreateUser(e.ctx, db.CreateUserParams{ID: id, Kind: "admin", Email: &email, DisplayName: "Chủ", AdminRole: &role}))
	_, code, _, err := admin.NewMachine(e.ctx, e.q, id, "Máy của chủ")
	check(e.T, err)
	c := e.browser()
	c.activate(code, 200)
	c.signIn("chu", email)
	return c
}

func (c *client) page(path string) (int, string) {
	c.e.Helper()
	res, err := c.http.Get(c.e.base + path)
	check(c.e.T, err)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(raw)
}

func (c *client) activate(code string, want int) {
	c.e.Helper()
	// Không theo chuyển hướng: bản build trong test có thể chưa nhúng dashboard.
	h := *c.http
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := h.PostForm(c.e.base+"/auth/machine", url.Values{"code": {strings.ToLower(code)}})
	check(c.e.T, err)
	res.Body.Close()
	got := res.StatusCode
	if got == http.StatusSeeOther {
		got = 200
	}
	if got != want {
		c.e.Fatalf("kích hoạt máy: %d, cần %d", got, want)
	}
}

// signIn đăng nhập bằng tài khoản IdP có sub và email đã xác minh; trả mã HTTP của bước đăng nhập.
func (c *client) signIn(sub, email string) int {
	c.e.Helper()
	c.e.idp.Subject, c.e.idp.Email = sub, email
	res, err := c.http.Get(c.e.base + "/auth/login")
	check(c.e.T, err)
	res.Body.Close()
	var me struct {
		CSRF string `json:"csrf_token"`
	}
	c.call("GET", "/api/v1/me", nil, &me)
	c.csrf = me.CSRF
	return res.StatusCode
}

func (c *client) must(method, path string, body, out any, want int) {
	c.e.Helper()
	if code := c.call(method, path, body, out, append([]string{"Idempotency-Key", uuid.NewString()}, reasonHeader...)...); code != want {
		c.e.Fatalf("%s %s: %d, cần %d", method, path, code, want)
	}
}

type account struct {
	ID       string
	Role     string
	Machines []struct {
		ID, Name string
		Current  bool
	}
}

func (c *client) accounts() []account {
	c.e.Helper()
	var a struct{ Accounts []account }
	c.must("GET", "/api/v1/access", nil, &a, 200)
	return a.Accounts
}

// invite thêm một người xem được departments, kích hoạt máy của họ và đăng nhập.
func (c *client) invite(role, email string, departments ...string) (string, *client) {
	c.e.Helper()
	var acc, m struct{ ID, Code string }
	c.must("POST", "/api/v1/access/accounts", map[string]any{"display_name": email, "email": email, "role": role, "departments": departments}, &acc, 200)
	c.must("POST", "/api/v1/access/accounts/"+acc.ID+"/machines", map[string]any{"name": "Laptop"}, &m, 200)
	b := c.e.browser()
	b.activate(m.Code, 200)
	b.signIn("sub-"+email, email)
	b.must("GET", "/api/v1/me", nil, nil, 200)
	return acc.ID, b
}

// installed cài một máy bằng mã của phòng ban; máy hiện trong danh sách chờ.
func (c *client) installed(department, account string) *simagent.Identity {
	c.e.Helper()
	var tok struct{ Token, Command string }
	c.must("POST", "/api/v1/enrollment-tokens", map[string]any{"max_uses": 50, "valid_days": 30, "department": department}, &tok, 200)
	for _, part := range []string{"msiexec /i dlp-agent.msi /qn SERVER_ADDR=", "SERVER_NAME=", "CA_PINS=\"", "RELEASE_KEY=", "ENROLL_TOKEN=" + tok.Token} {
		if !strings.Contains(tok.Command, part) {
			c.e.Errorf("lệnh cài thiếu %s: %s", part, tok.Command)
		}
	}
	id, err := c.e.target.EnrollMachine(c.e.ctx, tok.Token, uuid.NewString(), &dlpv1.MachineInfo{Hostname: "PC-" + account, Manufacturer: "Dell Inc.", Model: "Latitude 5440", LogonAccount: `CTY\` + account, LogonName: "Tên " + account})
	check(c.e.T, err)
	if id.Active {
		c.e.Fatal("máy mới phải chờ chủ xác nhận")
	}
	return id
}

func (c *client) assign(device, account, department string) {
	c.e.Helper()
	c.must("POST", "/api/v1/devices/"+device+"/assign", map[string]any{"account": `CTY\` + account, "display_name": "Tên " + account, "department": department, "notice_acked": true}, nil, 200)
}

func TestOnlyKnownMachinesGetTheUI(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	if code, body := own.page("/auth/gate.css"); code != 200 || body == "" {
		t.Error("thiếu style của trang nhập mã")
	}

	stranger := e.browser()
	for _, path := range []string{"/", "/devices", "/assets/index.js", "/auth/login", "/auth/callback"} {
		if code, body := stranger.page(path); code != 403 || (path != "/auth/callback" && !strings.Contains(body, "/auth/machine")) {
			t.Errorf("máy lạ mở %s: %d", path, code)
		}
	}
	if _, body := stranger.page(`/?code="><script>`); strings.Contains(body, "<script>") {
		t.Error("mã trong đường dẫn phải được escape")
	}
	if stranger.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("máy lạ không gọi được API")
	}
	stranger.activate("AAAA-BBBB-CCCC", 403)

	// Cookie phiên chép sang máy khác thì vô dụng.
	u, _ := url.Parse(e.base)
	for _, c := range own.http.Jar.Cookies(u) {
		if c.Name == "__Host-dlp_session" {
			c.Path, c.Secure = "/", true
			stranger.http.Jar.SetCookies(u, []*http.Cookie{c})
		}
	}
	if stranger.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("phiên của chủ dùng được trên máy chưa cấp")
	}

	id, guest := own.invite("analyst", "an@congty.vn", "Backend")
	// Đúng máy nhưng sai tài khoản, và tài khoản không có trong danh sách.
	if guest.signIn("chu", "chu@congty.vn") != 403 || guest.signIn("la", "la@congty.vn") != 403 {
		t.Error("máy của người này không được dùng cho tài khoản khác")
	}
	guest.signIn("sub-an@congty.vn", "")
	guest.must("GET", "/api/v1/me", nil, nil, 200)

	// Mã dùng một lần.
	var m struct{ ID, Code string }
	own.must("POST", "/api/v1/access/accounts/"+id+"/machines", map[string]any{"name": "Máy bàn"}, &m, 200)
	e.browser().activate(m.Code, 200)
	e.browser().activate(m.Code, 403)

	for _, a := range own.accounts() {
		for _, m := range a.Machines {
			want := 204
			if m.Current {
				want = 409 // không tự khóa mình ra ngoài
			}
			own.must("POST", "/api/v1/access/machines/"+m.ID+"/revoke", nil, nil, want)
		}
	}
	if guest.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("máy vừa thu hồi vẫn vào được")
	}
	if code, _ := guest.page("/"); code != 403 {
		t.Error("máy vừa thu hồi vẫn mở được giao diện")
	}
}

func TestSingleOwner(t *testing.T) {
	e := newEnv(t)
	old := e.login("policy_admin") // có từ trước khi có chủ
	own := e.managed()
	if old.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("quản trị viên cũ phải mất quyền khi hệ thống có chủ")
	}
	role, email := "owner", "chu2@congty.vn"
	if err := e.q.CreateUser(e.ctx, db.CreateUserParams{ID: uuid.New(), Kind: "admin", Email: &email, DisplayName: "Chủ 2", AdminRole: &role}); err == nil {
		t.Error("có được hai chủ")
	}
	for _, role := range []string{"owner", "policy_admin", "auditor"} {
		own.must("POST", "/api/v1/access/accounts", map[string]any{"display_name": "X", "email": "x@congty.vn", "role": role, "departments": []string{"Backend"}}, nil, 400)
	}
	own.must("POST", "/api/v1/access/accounts", map[string]any{"display_name": "X", "email": "x@congty.vn", "role": "viewer", "departments": []string{}}, nil, 400)
	me := own.accounts()[0]
	own.must("PATCH", "/api/v1/access/accounts/"+me.ID, map[string]any{"status": "disabled"}, nil, 404)

	id, guest := own.invite("responder", "an@congty.vn", "Backend")
	own.must("POST", "/api/v1/access/accounts", map[string]any{"display_name": "X", "email": "AN@congty.vn", "role": "viewer", "departments": []string{"QA"}}, nil, 409)
	for _, c := range []struct{ method, path string }{
		{"GET", "/access"}, {"POST", "/access/accounts"}, {"PATCH", "/access/accounts/" + id}, {"POST", "/access/accounts/" + id + "/machines"},
		{"GET", "/enrollment-tokens"}, {"POST", "/enrollment-tokens"}, {"POST", "/devices/" + id + "/assign"}, {"GET", "/admin-actions"},
		{"GET", "/rules"}, {"GET", "/policy-bundles"}, {"GET", "/releases"}, {"POST", "/fleet-alerts/" + id + "/ack"},
	} {
		if code := guest.call(c.method, "/api/v1"+c.path, map[string]any{}, nil); code != 403 {
			t.Errorf("người được thêm gọi %s %s: %d", c.method, c.path, code)
		}
	}
	own.must("PATCH", "/api/v1/access/accounts/"+id, map[string]any{"status": "disabled"}, nil, 204)
	if guest.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Error("tài khoản vừa khóa vẫn vào được")
	}
	for _, path := range []string{"/devices", "/rules", "/admin-actions", "/overview", "/incidents", "/audit-events", "/employees"} {
		own.must("GET", "/api/v1"+path, nil, nil, 200)
	}
}

// Máy cài xong tự vào danh sách kèm hãng và tài khoản; chủ chỉ xác nhận hoặc sửa.
func TestInstalledMachineAppearsForOwner(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	id := own.installed("Backend", "an")
	type device struct {
		ID, Manufacturer, Model, Department string
		Account                             string `json:"logon_account"`
		Name                                string `json:"logon_name"`
		Owner                               string `json:"owner_name"`
		State                               string `json:"enroll_state"`
	}
	get := func() (d device) {
		own.must("GET", "/api/v1/devices/"+id.DeviceID, nil, &d, 200)
		return d
	}
	if d := get(); d != (device{id.DeviceID, "Dell Inc.", "Latitude 5440", "Backend", `CTY\an`, "Tên an", "", "pending"}) {
		t.Errorf("máy mới cài: %+v", d)
	}

	// Lúc cài chưa có ai đăng nhập; máy đang chờ vẫn báo được người dùng về sau, nhưng chưa gửi được log.
	conn := e.dial(id)
	report := func(m *dlpv1.MachineInfo) error {
		_, err := dlpv1.NewEnrollmentClient(conn).ReportMachine(e.ctx, m)
		return err
	}
	check(t, report(&dlpv1.MachineInfo{LogonAccount: "CTY\\binh\x00\n", LogonName: strings.Repeat("ô", 500)}))
	if d := get(); d.Account != `CTY\binh` || len([]rune(d.Name)) != 200 || d.Model != "Latitude 5440" {
		t.Errorf("sau khi báo lại: %+v", d)
	}
	check(t, report(&dlpv1.MachineInfo{LogonAccount: `CTY\an`, LogonName: "Tên an"}))
	s := simagent.NewSpool(id, chain.StreamSecurity)
	check(t, s.Add("agent.started", "AGENT", "INFO", 0, nil))
	_, err := upload(e.ctx, conn, batch(t, s, 1))
	wantCode(t, err, codes.FailedPrecondition)

	path := "/api/v1/devices/" + id.DeviceID + "/assign"
	who := map[string]any{"account": `CTY\an`, "display_name": "Nguyễn Văn An", "department": "Backend"}
	own.must("POST", path, who, nil, 409) // chưa xác nhận thông báo giám sát
	who["notice_acked"] = true
	own.must("POST", path, who, nil, 200)
	if d := get(); d.State != "active" || d.Owner != "Nguyễn Văn An" {
		t.Errorf("sau khi xác nhận: %+v", d)
	}
	_, err = upload(e.ctx, conn, batch(t, s, 1))
	check(t, err)

	// Sửa tên và chuyển phòng: cùng một nhân viên, mọi máy của người đó đi theo.
	second := own.installed("Backend", "an")
	own.must("POST", "/api/v1/devices/"+second.DeviceID+"/assign", map[string]any{"account": `cty\AN`, "display_name": "Nguyễn Thị An", "department": "Mobile"}, nil, 200)
	if d := get(); d.Owner != "Nguyễn Thị An" || d.Department != "Mobile" {
		t.Errorf("sau khi sửa: %+v", d)
	}
	var people struct{ Items []json.RawMessage }
	own.must("GET", "/api/v1/employees", nil, &people, 200)
	if len(people.Items) != 1 {
		t.Errorf("có %d nhân viên, cần 1", len(people.Items))
	}

	var codesList struct{ Items []struct{ ID string } }
	own.must("GET", "/api/v1/enrollment-tokens", nil, &codesList, 200)
	own.must("POST", "/api/v1/enrollment-tokens/"+codesList.Items[0].ID+"/revoke", nil, nil, 204)
	own.must("GET", "/api/v1/enrollment-tokens", nil, &codesList, 200)
	if len(codesList.Items) != 1 {
		t.Errorf("còn %d mã, cần 1", len(codesList.Items))
	}
}

// Máy cài lại Windows tự hiện ở danh sách chờ; chủ xác nhận thì bản ghi cũ nghỉ. Không cách nào trong đó chiếm được máy đang chạy.
func TestReinstalledMachineReplacesOldRecord(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	var tok struct{ Token string }
	own.must("POST", "/api/v1/enrollment-tokens", map[string]any{"max_uses": 50, "valid_days": 30, "department": "Backend"}, &tok, 200)
	install := func(serial, host string) *simagent.Identity {
		t.Helper()
		id, err := e.target.EnrollMachine(e.ctx, tok.Token, serial, &dlpv1.MachineInfo{Hostname: host, LogonAccount: `CTY\an`, LogonName: "Tên an"})
		check(t, err)
		return id
	}
	state := func(id *simagent.Identity) string {
		var d struct {
			State string `json:"enroll_state"`
		}
		own.must("GET", "/api/v1/devices/"+id.DeviceID, nil, &d, 200)
		return d.State
	}
	who := map[string]any{"account": `CTY\an`, "display_name": "Tên an", "department": "Backend", "notice_acked": true}
	confirm := func(id *simagent.Identity, want int) {
		t.Helper()
		own.must("POST", "/api/v1/devices/"+id.DeviceID+"/assign", who, nil, want)
	}
	seen := func(id *simagent.Identity, ago string) {
		_, err := e.owner.Exec(e.ctx, "UPDATE devices SET last_seen_at = now() - $2::text::interval WHERE id = $1", id.DeviceID, ago)
		check(t, err)
	}

	old := install("SN-1", "PC-CU")
	confirm(old, 200)
	e.store(old, chain.StreamSecurity, func(s *simagent.Spool) { check(t, s.Add("agent.started", "AGENT", "INFO", 0, nil)) })
	seen(old, "1 second")
	abandoned, fresh := install("SN-1", "PC-DO-DANG"), install("SN-1", "PC-MOI")
	if state(fresh) != "pending" || state(old) != "active" {
		t.Fatalf("mới cài lại: máy mới %s, máy cũ %s", state(fresh), state(old))
	}

	confirm(fresh, 409) // bản cũ còn sống thì đây không phải máy cài lại
	if state(fresh) != "pending" || state(old) != "active" {
		t.Fatalf("bị từ chối mà vẫn đổi: máy mới %s, máy cũ %s", state(fresh), state(old))
	}
	seen(old, "2 minutes")
	confirm(old, 200) // sửa máy đang chạy không được đụng tới máy đang chờ cùng serial
	if state(fresh) != "pending" {
		t.Fatal("sửa máy cũ làm mất máy đang chờ")
	}
	confirm(fresh, 200)
	if state(fresh) != "active" || state(old) != "retired" || state(abandoned) != "retired" {
		t.Fatalf("sau khi xác nhận: máy mới %s, máy cũ %s, lần cài dở %s", state(fresh), state(old), state(abandoned))
	}
	s := simagent.NewSpool(old, chain.StreamWeb)
	check(t, s.Add("web.visit", "WEB_ACCESS", "INFO", 0, nil))
	_, err := upload(e.ctx, e.dial(old), batch(t, s, 1))
	wantCode(t, err, codes.PermissionDenied)
	var logs int
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM audit_logs WHERE device_id = $1", old.DeviceID).Scan(&logs))
	if logs != 1 {
		t.Errorf("nhật ký cũ còn %d dòng, cần 1", logs)
	}
	var reason string
	check(t, e.owner.QueryRow(e.ctx, "SELECT reason FROM admin_actions WHERE action = 'device.assign' AND target_id = $1", fresh.DeviceID).Scan(&reason))
	if !strings.Contains(reason, "PC-CU ("+old.DeviceID+")") {
		t.Errorf("nhật ký quản trị không ghi máy bị thay: %q", reason)
	}

	// Máy đã thu hồi thì không tự quay lại danh sách chờ bằng cách cài lại.
	own.must("POST", "/api/v1/devices/"+fresh.DeviceID+"/revoke", map[string]any{"reason": "Máy bị mất cắp"}, nil, 204)
	_, err = e.target.EnrollAs(e.ctx, tok.Token, "SN-1", "PC-TROM")
	wantCode(t, err, codes.AlreadyExists)
	own.must("POST", "/api/v1/devices/"+fresh.DeviceID+"/retire", map[string]any{"reason": "Tìm lại được máy"}, nil, 204)
	if state(install("SN-1", "PC-VE")) != "pending" {
		t.Error("cho nghỉ hẳn rồi thì phải cài lại được")
	}
}

// TestApprovePendingSkipsReinstalled chạy dlpctl thật: duyệt hàng loạt không được lặng lẽ thay một máy đang có.
func TestApprovePendingSkipsReinstalled(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	var tok struct{ Token string }
	own.must("POST", "/api/v1/enrollment-tokens", map[string]any{"max_uses": 50, "valid_days": 30, "department": "Backend"}, &tok, 200)
	install := func(serial, host string) *simagent.Identity {
		id, err := e.target.EnrollMachine(e.ctx, tok.Token, serial, &dlpv1.MachineInfo{Hostname: host, LogonAccount: `CTY\an`, LogonName: "Tên an"})
		check(t, err)
		return id
	}
	old := install("SN-1", "PC-CU")
	own.assign(old.DeviceID, "an", "Backend")
	again, other := install("SN-1", "PC-CAI-LAI"), install("SN-2", "PC-KHAC")
	var actor, employee string
	check(t, e.owner.QueryRow(e.ctx, "SELECT id FROM users WHERE admin_role = 'owner'").Scan(&actor))
	check(t, e.owner.QueryRow(e.ctx, "SELECT owner_user_id FROM devices WHERE id = $1", old.DeviceID).Scan(&employee))

	exe := filepath.Join(t.TempDir(), "dlpctl.exe")
	if out, err := exec.CommandContext(e.ctx, "go", "build", "-o", exe, "../../cmd/dlpctl").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	cmd := exec.CommandContext(e.ctx, exe, "approve-pending", "-actor", actor, "-owner", employee)
	cmd.Env = append(os.Environ(), "DLP_DATABASE_URL="+e.pg.String())
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != "1" || !strings.Contains(stderr.String(), "bỏ qua PC-CAI-LAI: trùng serial với PC-CU") {
		t.Fatalf("err %v, in ra %q, báo %q", err, out, stderr.String())
	}
	for id, want := range map[*simagent.Identity]string{old: "active", again: "pending", other: "active"} {
		var got string
		check(t, e.owner.QueryRow(e.ctx, "SELECT enroll_state FROM devices WHERE id = $1", id.DeviceID).Scan(&got))
		if got != want {
			t.Errorf("%s: %s, cần %s", id.DeviceID, got, want)
		}
	}
}

func TestDepartmentScope(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	mine, other := own.installed("Backend", "an"), own.installed("QA", "binh")
	own.assign(mine.DeviceID, "an", "Backend")
	own.assign(other.DeviceID, "binh", "QA")
	incident := map[string]string{}
	events := map[string]string{}
	for _, id := range []*simagent.Identity{mine, other} {
		e.store(id, chain.StreamSecurity, func(s *simagent.Spool) {
			check(t, s.Add("git.push", "GIT", "INFO", 0, map[string]any{"host": "github.com"}))
		})
		e.store(id, chain.StreamWeb, func(s *simagent.Spool) {
			check(t, s.Add("web.visit", "WEB_ACCESS", "INFO", 0, map[string]any{"host": "vnexpress.net", "visit_count": 1}))
		})
		incident[id.DeviceID] = uuid.NewString()
		_, err := e.owner.Exec(e.ctx, "INSERT INTO incidents (id, device_id, max_score, summary) VALUES ($1, $2, 90, 'thử')", incident[id.DeviceID], id.DeviceID)
		check(t, err)
		var ev string
		check(t, e.owner.QueryRow(e.ctx, "SELECT event_id FROM audit_logs WHERE device_id = $1 AND stream = 'SECURITY' LIMIT 1", id.DeviceID).Scan(&ev))
		events[id.DeviceID] = ev
	}
	_, guest := own.invite("responder", "a@congty.vn", "Backend")

	count := func(c *client, path string) int {
		t.Helper()
		var l struct{ Items []json.RawMessage }
		c.must("GET", "/api/v1"+path, nil, &l, 200)
		return len(l.Items)
	}
	for _, path := range []string{"/devices", "/incidents", "/audit-events", "/audit-events?stream=WEB", "/audit-events?q=github", "/employees"} {
		if g, o := count(guest, path), count(own, path); g != 1 || o != 2 {
			t.Errorf("%s: khách thấy %d, chủ thấy %d", path, g, o)
		}
	}
	var o struct {
		Open int64 `json:"open_incidents"`
	}
	guest.must("GET", "/api/v1/overview", nil, &o, 200)
	if o.Open != 1 {
		t.Errorf("tổng quan của khách đếm %d sự cố", o.Open)
	}
	own.must("GET", "/api/v1/overview", nil, &o, 200)
	if o.Open != 2 {
		t.Errorf("tổng quan của chủ đếm %d sự cố", o.Open)
	}

	why := map[string]any{"reason": why}
	lock := map[string]any{"action": "SOFT_LOCK", "reason": why["reason"]}
	for id, codes := range map[string][3]int{mine.DeviceID: {200, 204, 200}, other.DeviceID: {404, 404, 409}} {
		d, i, ev := "/api/v1/devices/"+id, "/api/v1/incidents/"+incident[id], "/api/v1/audit-events/"+events[id]
		for _, path := range []string{d, i, i + "/timeline", i + "/evidence", ev, ev + "/verify"} {
			guest.must("GET", path, nil, nil, codes[0])
		}
		guest.must("PATCH", i, map[string]any{"status": "investigating"}, nil, codes[1])
		guest.must("POST", i+"/notes", map[string]any{"body": "đã xem"}, nil, codes[0])
		guest.must("POST", d+"/recovery-codes", map[string]any{"challenge": "ABCD2345", "reason": why["reason"]}, nil, codes[0])
		guest.must("POST", d+"/lock-commands", lock, nil, codes[2])
	}
	for _, path := range []string{"/lock-commands", "/web-visits", "/system-changes"} {
		if n := count(guest, "/devices/"+other.DeviceID+path); n != 0 {
			t.Errorf("%s của phòng khác: thấy %d dòng", path, n)
		}
	}
	guest.must("POST", "/api/v1/devices/"+other.DeviceID+"/revoke", why, nil, 404)

	conn := guest.ws()
	subscribe(t, conn, "device:"+other.DeviceID)
	next(t, conn, "error", nil)
	subscribe(t, conn, "device:"+mine.DeviceID)
	next(t, conn, "subscribed", nil)
	subscribe(t, conn, "fleet")
	next(t, conn, "subscribed", nil)
	beat := func(id *simagent.Identity) {
		go (&simagent.Beater{Every: 100_000_000, Live: func() *dlpv1.LiveActivity { return nil }}).Serve(e.ctx, e.dial(id))
	}
	beat(other)
	beat(mine)
	for range 3 {
		next(t, conn, "devices", func(raw json.RawMessage) bool {
			if strings.Contains(string(raw), other.DeviceID) {
				t.Error("lưới trực tiếp lộ máy của phòng khác")
			}
			return strings.Contains(string(raw), mine.DeviceID)
		})
	}

	// Chuyển máy sang phòng khác là người của phòng cũ hết thấy.
	own.assign(mine.DeviceID, "an", "QA")
	if n := count(guest, "/devices"); n != 0 {
		t.Errorf("sau khi chuyển phòng khách vẫn thấy %d máy", n)
	}
	guest.must("POST", "/api/v1/logout", nil, nil, 204)
}

// Chủ đặt tên máy theo nhân viên; tên trong Windows vẫn còn để đối chiếu nhật ký.
func TestOwnerRenamesMachine(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	id := own.installed("Backend", "an")
	type device struct {
		Hostname, Label string
		Hardware        struct {
			CPU   string `json:"cpu"`
			RAM   int    `json:"ram_mb"`
			Disks []struct {
				Model string
				Size  int `json:"size_gb"`
			}
		}
	}
	get := func(c *client) (d device) {
		c.e.Helper()
		c.must("GET", "/api/v1/devices/"+id.DeviceID, nil, &d, 200)
		return d
	}
	conn := e.dial(id)
	report := func(m *dlpv1.MachineInfo) {
		_, err := dlpv1.NewEnrollmentClient(conn).ReportMachine(e.ctx, m)
		check(t, err)
	}
	report(&dlpv1.MachineInfo{Hardware: &dlpv1.Hardware{Cpu: "Core i7\x00", RamMb: 16384, Disks: slices.Repeat([]*dlpv1.Disk{{Model: "Samsung", SizeGb: 512}}, 100)}})
	report(&dlpv1.MachineInfo{LogonAccount: `CTY\an`, LogonName: "Tên an"}) // lần báo thiếu cấu hình không xóa cấu hình cũ
	if d := get(own); d.Hardware.CPU != "Core i7" || d.Hardware.RAM != 16384 || len(d.Hardware.Disks) != 16 || d.Hardware.Disks[0].Size != 512 || d.Label != "" {
		t.Errorf("cấu hình máy: %+v", d)
	}

	rename := "/api/v1/devices/" + id.DeviceID + "/rename"
	own.must("POST", rename, map[string]any{"label": "  Máy   của An "}, nil, 204)
	if d := get(own); d.Label != "Máy của An" || d.Hostname != "PC-an" {
		t.Errorf("sau khi đổi tên: %+v", d)
	}
	own.must("POST", rename, map[string]any{"label": strings.Repeat("a", 101)}, nil, 400)
	own.must("POST", "/api/v1/devices/"+uuid.NewString()+"/rename", map[string]any{"label": "x"}, nil, 404)

	own.must("POST", "/api/v1/devices/"+id.DeviceID+"/assign", map[string]any{"account": `CTY\an`, "display_name": "Nguyễn Văn An", "department": "Backend", "notice_acked": true, "rename": true}, nil, 200)
	_, guest := own.invite("responder", "ha@congty.vn", "Backend")
	if d := get(guest); d.Label != "Nguyễn Văn An" {
		t.Errorf("người được thêm phải thấy tên mới: %+v", d)
	}
	guest.must("POST", rename, map[string]any{"label": "Tên khác"}, nil, 403)
	own.must("POST", rename, map[string]any{"label": " "}, nil, 204)
	if d := get(own); d.Label != "" {
		t.Errorf("chưa bỏ được tên đã đặt: %+v", d)
	}
}
