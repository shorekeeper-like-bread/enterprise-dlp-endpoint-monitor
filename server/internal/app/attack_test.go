package app_test

// Các bài ở đây đứng ở phía kẻ tấn công: người ngoài mạng, nhân viên có máy đã cài agent, người được chủ cho xem
// một phòng ban. Mỗi bài thử vượt quyền trên server thật chạy ở localhost.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/simagent"
)

// from trả một trình duyệt lạ nối từ địa chỉ khác; cả dải 127.0.0.0/8 đều là máy này.
func (e *env) from(ip string) *client {
	c := e.browser()
	c.http.Transport.(*http.Transport).DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}).DialContext
	return c
}

func (c *client) guess(code string) int {
	h := *c.http
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := h.PostForm(c.e.base+"/auth/machine", url.Values{"code": {code}})
	if err != nil {
		return 0
	}
	res.Body.Close()
	return res.StatusCode
}

func (e *env) alerts(kind string) (n int) {
	e.Helper()
	check(e.T, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM fleet_alerts WHERE kind = $1", kind).Scan(&n))
	return n
}

func TestAttackGuessMachineCode(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	var acc, m struct{ ID, Code string }
	own.must("POST", "/api/v1/access/accounts", map[string]any{"display_name": "An", "email": "an@congty.vn", "role": "viewer", "departments": []string{"QA"}}, &acc, 200)
	own.must("POST", "/api/v1/access/accounts/"+acc.ID+"/machines", map[string]any{"name": "Laptop"}, &m, 200)

	// Cùng địa chỉ với chủ, gửi dồn một lúc.
	attacker := e.browser()
	var wrong, blocked atomic.Int32
	var wg sync.WaitGroup
	for i := range 80 {
		wg.Go(func() {
			switch attacker.guess(fmt.Sprintf("AAAA-BBBB-%04d", i)) {
			case 403:
				wrong.Add(1)
			case 429:
				blocked.Add(1)
			}
		})
	}
	wg.Wait()
	if wrong.Load() > 10 || wrong.Load()+blocked.Load() != 80 {
		t.Errorf("lọt %d lần thử, chặn %d", wrong.Load(), blocked.Load())
	}
	if code := attacker.guess(m.Code); code != 429 {
		t.Errorf("đang bị chặn mà mã đúng vẫn cho biết là đúng: %d", code)
	}
	own.must("GET", "/api/v1/me", nil, nil, 200) // người đã vào từ trước không bị vạ lây
	if code := e.from("127.0.0.2").guess(m.Code); code != http.StatusSeeOther {
		t.Errorf("người dùng ở địa chỉ khác bị chặn oan: %d", code)
	}
	if e.alerts("probing") != 1 {
		t.Error("chủ phải được báo là có người dò mã")
	}
}

func TestAttackGuessInstallToken(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	stranger := dlpv1.NewEnrollmentClient(e.dial(nil))
	var refused, blocked, other atomic.Int32
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 140 {
				_, err := stranger.Enroll(e.ctx, &dlpv1.EnrollRequest{Token: fmt.Sprint(worker, i), CsrDer: []byte("rác"), SerialNumber: "X", Hostname: "X", OsPlatform: "windows"})
				switch status.Code(err) {
				case codes.PermissionDenied: // không phải InvalidArgument: chưa có token đúng thì CSR không được xét
					refused.Add(1)
				case codes.ResourceExhausted:
					blocked.Add(1)
				default:
					other.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if refused.Load() != 1000 || blocked.Load() != 120 || other.Load() != 0 || e.alerts("probing") != 1 {
		t.Errorf("từ chối %d, chặn %d, khác %d, báo động %d", refused.Load(), blocked.Load(), other.Load(), e.alerts("probing"))
	}
	// Máy đang chạy ở cùng địa chỉ vẫn gửi log bình thường.
	s := simagent.NewSpool(id, chain.StreamSecurity)
	addFiles(t, s, 1)
	_, err := upload(e.ctx, conn, batch(t, s, 1))
	check(t, err)
}

// apiRoutes đọc mọi đường của API trừ đăng xuất; một test khác bảo đảm tài liệu khớp code.
func apiRoutes(t *testing.T) (routes [][2]string) {
	t.Helper()
	raw, err := os.ReadFile("../../../shared-proto/openapi/admin.yaml")
	check(t, err)
	path := ""
	for line := range strings.Lines(strings.ReplaceAll(string(raw), "\r", "")) {
		if m := regexp.MustCompile(`^  (/\S*):\n?$`).FindStringSubmatch(line); m != nil {
			path = "/api/v1" + m[1]
		} else if m := regexp.MustCompile(`^    (get|post|patch|delete):\n?$`).FindStringSubmatch(line); m != nil && path != "/api/v1/logout" {
			routes = append(routes, [2]string{strings.ToUpper(m[1]), path})
		}
	}
	if len(routes) < 40 {
		t.Fatalf("chỉ đọc được %d đường", len(routes))
	}
	return routes
}

func TestAttackEveryRoute(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	mine := own.installed("Backend", "an")
	own.assign(mine.DeviceID, "an", "Backend")
	_, guest := own.invite("responder", "a@congty.vn", "Backend")
	noCookie, forged := e.browser(), e.browser()
	u, _ := url.Parse(e.base)
	for _, name := range []string{"__Host-dlp_session", "__Host-dlp_machine"} {
		forged.http.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Path: "/", Secure: true}})
	}
	// Người được cho xem một phòng, kể cả vai trò cao nhất, không đụng được tới chuyện của cả hệ thống.
	closed := regexp.MustCompile(`^POST /api/v1/employees$|^\w+ /api/v1/(access|admin-actions|rules|policy-bundles|releases|enrollment-tokens|fleet-alerts)|/(assign|rename|approve|retire|uninstall-tokens|uninstall-permission|notice-ack)$`)
	for _, r := range apiRoutes(t) {
		method, path := r[0], strings.ReplaceAll(r[1], "{id}", uuid.NewString())
		for who, c := range map[string]*client{"không cookie": noCookie, "cookie bịa": forged} {
			if code := c.call(method, path, map[string]any{}, nil); code != 401 {
				t.Errorf("%s: %s %s trả %d", who, method, path, code)
			}
		}
		if method != "GET" {
			if code := own.call(method, path, map[string]any{}, nil, "X-CSRF-Token", ""); code != 403 {
				t.Errorf("thiếu mã CSRF: %s %s trả %d", method, path, code)
			}
			if code := own.call(method, path, map[string]any{}, nil, "Sec-Fetch-Site", "same-site"); code != 403 {
				t.Errorf("gửi từ tên miền con khác: %s %s trả %d", method, path, code)
			}
		}
		if code := guest.call(method, path, map[string]any{}, nil, reasonHeader...); closed.MatchString(method+" "+path) != (code == 403) {
			t.Errorf("khách: %s %s trả %d", method, path, code)
		}
	}
}

// Dữ liệu rác và chuỗi tiêm lệnh không được làm server lỗi 5xx; client.call tự báo khi gặp.
func TestAttackMalformedInput(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	mine := own.installed("Backend", "an")
	own.assign(mine.DeviceID, "an", "Backend")
	evil := []string{"'; DROP TABLE users; --", "' OR 1=1 --", "\x00", "%", `\`, "\xff\xfe", "$1", "{}", "-1", "99999999999999999999", "../../etc/passwd", strings.Repeat("a", 8000), "0001-01-01T00:00:00Z", "NaN", "\u202e"}
	params := []string{"q", "category", "cursor", "device_id", "from", "to", "group", "incident_id", "min_severity", "status", "stream", "user_id"}
	bodies := []string{"", "null", "[]", `"x"`, "0", "{", `{"a":1}`, strings.Repeat("[", 20_000), `{"reason":"\u0000\ud800 mười ký tự trở lên","name":"\u0000","action":"SOFT_LOCK"}`, `{"reason":1e999}`}
	for _, r := range apiRoutes(t) {
		for _, id := range []string{mine.DeviceID, "%27%00", "..%2f..%2f"} {
			path := strings.ReplaceAll(r[1], "{id}", id)
			if path == r[1] && id != mine.DeviceID {
				continue
			}
			switch r[0] {
			case "GET":
				q := url.Values{}
				for i, p := range params {
					own.call("GET", path+"?"+url.Values{p: {evil[i%len(evil)]}}.Encode(), nil, nil, reasonHeader...)
					q.Set(p, evil[(i+7)%len(evil)])
				}
				if strings.Contains(path, "/audit-events") || strings.Contains(path, "/devices/") {
					for _, p := range params {
						for _, v := range evil {
							own.call("GET", path+"?"+url.Values{p: {v}}.Encode(), nil, nil, reasonHeader...)
						}
					}
				}
				own.call("GET", path+"?"+q.Encode(), nil, nil, append(reasonHeader, "X-Access-Reason", "%zz%00")...)
			default:
				for _, b := range bodies {
					req, err := http.NewRequest(r[0], e.base+path, strings.NewReader(b))
					check(t, err)
					req.Header.Set("X-CSRF-Token", own.csrf)
					req.Header.Set("Idempotency-Key", "'\"%00;"+uuid.NewString())
					res, err := own.http.Do(req)
					check(t, err)
					raw, _ := io.ReadAll(res.Body)
					res.Body.Close()
					if res.StatusCode >= 500 {
						t.Errorf("%s %s %.40q: %d %s", r[0], path, b, res.StatusCode, raw)
					}
				}
			}
		}
	}
	own.must("GET", "/api/v1/me", nil, nil, 200)
}

func TestAttackLoginFlow(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	var asked atomic.Int32
	idp := e.idp.Config.Handler
	e.idp.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked.Add(1); idp.ServeHTTP(w, r) })
	u, _ := url.Parse(e.base)
	forge := func(c *client) int {
		state := base64.RawURLEncoding.EncodeToString([]byte(`{"State":"x","Nonce":"x","Verifier":"x","Next":"https://evil.example"}`))
		c.http.Jar.SetCookies(u, []*http.Cookie{{Name: "__Host-dlp_login", Value: state, Path: "/", Secure: true}})
		code, body := c.page("/auth/callback?state=x&code=ma-cua-idp")
		if strings.Contains(body, "ma-cua-idp") || strings.Contains(body, "evil.example") {
			t.Error("trang trả về nhắc lại dữ liệu của kẻ tấn công")
		}
		return code
	}
	stranger := e.browser()
	for range 5 {
		if code := forge(stranger); code != 403 {
			t.Errorf("người lạ: %d", code)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("người lạ bắt server gọi ra IdP %d lần", n)
	}
	// Máy đã cấp nhưng code giả: không được thành phiên mới, phiên cũ của chủ không đổi.
	jar, _ := cookiejar.New(nil)
	for _, c := range own.http.Jar.Cookies(u) {
		if c.Name == "__Host-dlp_machine" {
			c.Path, c.Secure = "/", true
			jar.SetCookies(u, []*http.Cookie{c})
		}
	}
	stolen := e.browser()
	stolen.http.Jar = jar
	if code := forge(stolen); code != 403 || stolen.call("GET", "/api/v1/me", nil, nil) != 401 {
		t.Errorf("cookie máy bị chép cộng với code giả: %d", code)
	}
	own.must("GET", "/api/v1/me", nil, nil, 200)
}

// Kẻ có một máy hợp lệ cố làm bẩn hoặc phá dữ liệu của hệ thống.
func TestAttackFromEnrolledMachine(t *testing.T) {
	e := newEnv(t)
	id, conn := e.device()
	victim, victimConn := e.device()
	c := e.login("responder")

	// Mượn chữ ký của mình để ghi log cho máy khác, và gửi lại nguyên batch của máy khác.
	s, v := simagent.NewSpool(id, chain.StreamSecurity), simagent.NewSpool(victim, chain.StreamSecurity)
	addFiles(t, s, 1)
	addFiles(t, v, 1)
	stolen := batch(t, v, 1)
	_, err := upload(e.ctx, conn, stolen)
	wantCode(t, err, codes.PermissionDenied)
	stolen.DeviceId = id.DeviceID
	if _, err = upload(e.ctx, conn, stolen); err == nil {
		t.Error("nhận batch ký bằng khóa của máy khác")
	}

	// Trả lời thay lệnh khóa của máy khác.
	l := c.lock(victim.DeviceID, "SOFT_LOCK")
	stream, err := dlpv1.NewCommandClient(conn).Connect(e.ctx)
	check(t, err)
	check(t, stream.Send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Hello{Hello: &dlpv1.CommandHello{LockState: dlpv1.LockState_LOCK_STATE_UNLOCKED}}}))
	_, err = stream.Recv()
	check(t, err)
	check(t, stream.Send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Ack{Ack: &dlpv1.CommandAck{
		CommandId: l.ID, CommandSeq: 1, Result: dlpv1.CommandResult_COMMAND_RESULT_APPLIED, LockState: dlpv1.LockState_LOCK_STATE_SOFT_LOCKED,
	}}}))
	// Lệnh của chính máy này tới sau ACK giả: lúc đó ACK giả đã được xử lý xong.
	own := c.lock(id.DeviceID, "SOFT_LOCK")
	eventually(t, "server đọc tới lệnh sau", func() bool { return c.state(own) == "DELIVERED" || c.state(own) == "PENDING" })
	if st := c.state(l); st != "PENDING" {
		t.Errorf("lệnh khóa của máy khác bị báo xong hộ: %s", st)
	}

	// Khai báo tên máy độc hại.
	junk := strings.Repeat("A", 100_000) + "\x00\x1b[31m\n<script>alert(1)</script>"
	_, err = dlpv1.NewEnrollmentClient(conn).ReportMachine(e.ctx, &dlpv1.MachineInfo{Hostname: junk, Model: "=cmd|'/c calc'!A1", LogonName: "<img src=x onerror=alert(1)>"})
	check(t, err)
	var name string
	check(t, e.owner.QueryRow(e.ctx, "SELECT hostname FROM devices WHERE id = $1", id.DeviceID).Scan(&name))
	if len(name) > 200 {
		t.Errorf("lưu tên máy dài %d", len(name))
	}
	res, err := c.http.Get(e.base + "/api/v1/devices")
	check(t, err)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if bytes.Contains(raw, []byte("<img")) || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		t.Error("API trả thẻ HTML nguyên dạng")
	}

	_, err = upload(e.ctx, victimConn, func() *dlpv1.AuditBatch { stolen.DeviceId = victim.DeviceID; return stolen }())
	check(t, err)
	if r := e.verify(); len(r.Problems) != 0 {
		t.Errorf("chuỗi log hỏng: %+v", r.Problems)
	}
}

func TestAttackConnections(t *testing.T) {
	e := newEnv(t)
	web := strings.TrimPrefix(e.base, "https://")
	insecure := &tls.Config{InsecureSkipVerify: true}

	for name, c := range map[string]struct {
		addr string
		max  uint16
	}{"web": {web, tls.VersionTLS11}, "agent": {e.target.Addr, tls.VersionTLS12}} {
		if conn, err := tls.Dial("tcp", c.addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: c.max}); err == nil {
			conn.Close()
			t.Errorf("cổng %s nhận TLS cũ", name)
		}
	}

	send := func(raw string) (int, error) {
		conn, err := tls.Dial("tcp", web, insecure)
		check(t, err)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		go io.WriteString(conn, raw)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		return res.StatusCode, nil
	}
	if code, err := send("GET / HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 100<<10) + "\r\n\r\n"); err == nil && code != 431 {
		t.Errorf("header 100 KB: %d", code)
	}
	for _, raw := range []string{
		"POST /auth/machine HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /api/v1/me HTTP/1.1\r\nHost: x\r\n\r\n",
		"TRACE / HTTP/1.1\r\nHost: x\r\nCookie: a=b\r\n\r\n",
		"GET /..%2f..%2f..%2fetc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET http://169.254.169.254/latest/meta-data HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
		"CONNECT 127.0.0.1:5432 HTTP/1.1\r\nHost: 127.0.0.1:5432\r\n\r\n",
	} {
		if code, err := send(raw); err == nil && code < 400 && code != http.StatusSeeOther && !strings.HasPrefix(raw, "GET") {
			t.Errorf("%.30q: %d", raw, code)
		}
	}

	c := e.login("policy_admin")
	req, _ := http.NewRequest("POST", e.base+"/api/v1/employees", io.LimitReader(neverEnding('a'), 3<<20))
	req.Header.Set("X-CSRF-Token", c.csrf)
	if res, err := c.http.Do(req); err == nil {
		res.Body.Close()
		if res.StatusCode < 400 || res.StatusCode >= 500 {
			t.Errorf("thân 3 MB: %d", res.StatusCode)
		}
	}

	// Kết nối treo: gửi nửa chừng rồi im. Server phải tự cắt, và trong lúc đó người khác vẫn dùng được.
	var hung []net.Conn
	open := func(addr string, start func(net.Conn)) {
		for range 200 {
			conn, err := net.Dial("tcp", addr)
			check(t, err)
			hung = append(hung, conn)
			if start != nil {
				start(conn)
			}
		}
	}
	open(web, nil)
	open(e.target.Addr, nil)
	for range 50 {
		conn, err := tls.Dial("tcp", web, insecure)
		check(t, err)
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Cham: ")
		hung = append(hung, conn)
	}
	if code := c.call("GET", "/api/v1/me", nil, nil); code != 200 {
		t.Errorf("người dùng thật bị ảnh hưởng: %d", code)
	}
	deadline := time.Now().Add(20 * time.Second)
	left := slices.DeleteFunc(hung, func(conn net.Conn) bool {
		defer conn.Close()
		conn.SetReadDeadline(deadline)
		_, err := io.Copy(io.Discard, conn)
		var timeout net.Error
		return err == nil || !(errors.As(err, &timeout) && timeout.Timeout())
	})
	if len(left) != 0 {
		t.Errorf("sau 20 giây còn %d kết nối treo", len(left))
	}
}

type neverEnding byte

func (b neverEnding) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}
