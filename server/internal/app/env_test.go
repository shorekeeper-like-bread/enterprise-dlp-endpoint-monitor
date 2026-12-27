package app_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"congty.vn/dlp/server/internal/admin"
	"congty.vn/dlp/server/internal/app"
	"congty.vn/dlp/server/internal/backup"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/oidctest"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/trust"
	"congty.vn/dlp/server/internal/verify"
)

const fqdn = "dlp.congty.local"

var pass = []byte("mat-khau-chi-dung-cho-test")

// Khóa dùng chung cho cả gói vì Argon2 cố ý chậm.
var sharedKeys = sync.OnceValues(func() (*keys.Set, error) {
	dir, err := os.MkdirTemp("", "dlp-test-keys")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	// CA một năm tuổi để thử được chứng chỉ thiết bị đã hết hạn từ lâu.
	if err := keys.Init(dir, pass, "Test", []string{fqdn}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now().AddDate(-1, 0, 0)); err != nil {
		return nil, err
	}
	return keys.Load(dir, pass)
})

type env struct {
	*testing.T
	ctx    context.Context
	keys   *keys.Set
	owner  *pgxpool.Pool // chủ sở hữu bảng, để giả làm kẻ can thiệp DB
	app    *pgxpool.Pool
	q      *db.Queries
	idp    *oidctest.IdP
	target simagent.Target
	base   string
	backup *backup.Config
	pg     *url.URL // database đang dùng, bằng tài khoản chủ sở hữu
	cancel context.CancelFunc
	done   chan error
}

// newEnv dựng một database riêng và chạy server thật trên cổng ngẫu nhiên.
func newEnv(t *testing.T) *env {
	t.Helper()
	t.Parallel()
	adminURL := os.Getenv("DLP_TEST_PG")
	if adminURL == "" {
		t.Fatal("cần DLP_TEST_PG; chạy: python scripts/dev.py test")
	}
	ctx := t.Context()
	set, err := sharedKeys()
	check(t, err)
	e := &env{T: t, ctx: ctx, keys: set, idp: oidctest.New()}
	t.Cleanup(e.idp.Close)
	e.pg, err = url.Parse(adminURL)
	check(t, err)
	e.createDB()
	check(t, store.Migrate(ctx, e.pg.String()))
	e.connect()
	e.start("127.0.0.1:0", "127.0.0.1:0")
	t.Cleanup(e.stop)
	return e
}

// createDB tạo database trống rồi trỏ e.pg vào đó.
func (e *env) createDB() {
	e.Helper()
	root, err := store.Open(e.ctx, e.pg.String())
	check(e.T, err)
	defer root.Close()
	name := "dlp_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = root.Exec(e.ctx, "CREATE DATABASE "+name)
	check(e.T, err)
	adminURL := os.Getenv("DLP_TEST_PG")
	e.Cleanup(func() {
		if root, err := store.Open(context.Background(), adminURL); err == nil {
			root.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
			root.Close()
		}
	})
	e.pg.Path = "/" + name
}

func (e *env) connect() {
	e.Helper()
	var err error
	e.owner, err = store.Open(e.ctx, e.pg.String())
	check(e.T, err)
	e.Cleanup(e.owner.Close)
	u := *e.pg
	u.User = url.UserPassword("dlp_server_test", "x")
	e.app, err = store.Open(e.ctx, u.String())
	check(e.T, err)
	e.Cleanup(e.app.Close)
	e.q = db.New(e.owner)
}

// ownKeys tạo bộ khóa riêng cho test có xoay khóa rồi khởi động lại server với nó.
func (e *env) ownKeys() string {
	e.Helper()
	dir := filepath.Join(e.TempDir(), "k0")
	check(e.T, keys.Init(dir, pass, "Test", []string{fqdn}, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now().AddDate(-1, 0, 0)))
	e.useKeys(dir)
	return dir
}

func (e *env) useKeys(dir string) {
	e.Helper()
	e.stop()
	set, err := keys.Load(dir, pass)
	check(e.T, err)
	e.keys = set
	e.start(e.target.Addr, strings.TrimPrefix(e.base, "https://"))
}

func (e *env) lag() (l db.TrustLagRow) {
	e.Helper()
	eventually(e.T, "server vừa bật phát bộ khóa", func() bool {
		var err error
		l, err = trust.Lag(e.ctx, e.q, e.keys)
		return err == nil
	})
	return l
}

func (e *env) start(agentAddr, httpAddr string) {
	e.Helper()
	agents, err := net.Listen("tcp", agentAddr)
	check(e.T, err)
	web, err := net.Listen("tcp", httpAddr)
	check(e.T, err)
	e.target = simagent.Target{Addr: agents.Addr().String(), ServerName: fqdn, Pins: e.keys.Pins}
	e.base = "https://" + web.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel, e.done = cancel, make(chan error, 1)
	go func() {
		e.done <- app.Run(ctx, app.Config{Pool: e.app, Keys: e.keys, Agents: agents, HTTP: web, Backup: e.backup, OIDC: admin.OIDCConfig{
			Issuer: e.idp.URL, ClientID: "dlp", ClientSecret: "s", RedirectURL: e.base + "/auth/callback", RequiredAMR: []string{"webauthn"},
		}})
	}()
}

func (e *env) stop() {
	if e.cancel != nil {
		e.cancel()
		if err := <-e.done; err != nil && !errors.Is(err, context.Canceled) {
			e.Errorf("server dừng với lỗi: %v", err)
		}
		e.cancel = nil
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Errorf("mã lỗi = %v (%v), cần %v", status.Code(err), err, want)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("hết giờ chờ: " + what)
}

type client struct {
	e    *env
	http *http.Client
	csrf string
}

func (e *env) addAdmin(role string) string {
	e.Helper()
	sub := role + "-" + uuid.NewString()
	check(e.T, e.q.CreateUser(e.ctx, db.CreateUserParams{ID: uuid.New(), Kind: "admin", OidcSubject: &sub, DisplayName: role, AdminRole: &role}))
	return sub
}

func (e *env) browser() *client {
	jar, _ := cookiejar.New(nil)
	roots := x509.NewCertPool()
	roots.AddCert(e.keys.Root)
	return &client{e: e, http: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}}
}

// login đi đủ vòng OIDC như trình duyệt.
func (e *env) login(role string) *client {
	e.Helper()
	e.idp.Subject = e.addAdmin(role)
	c := e.browser()
	res, err := c.http.Get(e.base + "/auth/login")
	check(e.T, err)
	res.Body.Close()
	var me struct {
		CSRF string `json:"csrf_token"`
		Role string
	}
	if code := c.call("GET", "/api/v1/me", nil, &me); code != 200 || me.Role != role {
		e.Fatalf("đăng nhập %s: %d %+v", role, code, me)
	}
	c.csrf = me.CSRF
	return c
}

func (c *client) call(method, path string, body, out any, header ...string) int {
	c.e.Helper()
	var r io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.e.base+path, r)
	check(c.e.T, err)
	req.Header.Set("X-CSRF-Token", c.csrf)
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := c.http.Do(req)
	check(c.e.T, err)
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if out != nil && res.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			c.e.Fatalf("%s %s: %s", method, path, raw)
		}
	}
	if res.StatusCode >= 500 {
		c.e.Errorf("%s %s: %d %s", method, path, res.StatusCode, raw)
	}
	return res.StatusCode
}

// employee tạo nhân viên và token ghi danh một lần.
func (c *client) employee(acked bool) (id, token string) {
	c.e.Helper()
	var emp struct{ ID string }
	if code := c.call("POST", "/api/v1/employees", map[string]any{"employee_code": uuid.NewString(), "display_name": "Nhân viên thử"}, &emp); code != 200 {
		c.e.Fatalf("tạo nhân viên: %d", code)
	}
	if acked {
		if code := c.call("POST", "/api/v1/employees/"+emp.ID+"/notice-ack", nil, nil); code != 204 {
			c.e.Fatalf("xác nhận thông báo: %d", code)
		}
	}
	var tok struct{ Token string }
	if code := c.call("POST", "/api/v1/enrollment-tokens", map[string]any{"owner_user_id": emp.ID}, &tok); code != 200 {
		c.e.Fatalf("tạo token: %d", code)
	}
	return emp.ID, tok.Token
}

// device trả một agent đã ghi danh và hoạt động.
func (e *env) device() (*simagent.Identity, *grpc.ClientConn) {
	e.Helper()
	_, token := e.login("policy_admin").employee(true)
	id, err := e.target.Enroll(e.ctx, token, uuid.NewString())
	check(e.T, err)
	if !id.Active {
		e.Fatal("máy phải hoạt động ngay")
	}
	return id, e.dial(id)
}

func (e *env) dial(id *simagent.Identity) *grpc.ClientConn {
	e.Helper()
	conn, err := e.target.Dial(id)
	check(e.T, err)
	e.Cleanup(func() { conn.Close() })
	return conn
}

func (e *env) verify() verify.Report {
	e.Helper()
	r, err := verify.All(e.ctx, e.owner, verify.Workers)
	check(e.T, err)
	return r
}

func (e *env) incidents(device string) (n int) {
	e.Helper()
	check(e.T, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM incidents WHERE device_id = $1", device).Scan(&n))
	return n
}

func upload(ctx context.Context, conn grpc.ClientConnInterface, b *dlpv1.AuditBatch) (uint64, error) {
	res, err := dlpv1.NewAuditClient(conn).UploadBatch(ctx, b)
	return res.GetAckedThroughSeq(), err
}
