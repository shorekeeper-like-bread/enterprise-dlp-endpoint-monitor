package admin

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/adminlog"
	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/command"
	"congty.vn/dlp/server/internal/guard"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/live"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	owner       = "owner" // chủ hệ thống, duy nhất, có mọi quyền
	viewer      = "viewer"
	analyst     = "analyst"
	responder   = "responder"
	policyAdmin = "policy_admin"
	auditor     = "auditor"
)

var (
	everyone      = []string{viewer, analyst, responder, policyAdmin, auditor}
	investigators = []string{analyst, responder, auditor} // xem live và log SECURITY
	webViewers    = []string{analyst, responder}          // xem nhật ký web, kèm lý do; cũng là người xử lý sự cố
)

type (
	Action = adminlog.Action
)

var Record = adminlog.Record

type Server struct {
	pool     *pgxpool.Pool
	oidc     OIDCConfig
	loginMu  sync.Mutex
	login    *login
	loginBad time.Time // lần gần nhất không nối được IdP
	codes    *guard.Guard
	commands *command.Service
	agents   *agentauth.Auth
	hub      *live.Hub
	policies *policy.Service
	master   []byte // khóa gốc để cấp mã khôi phục
	signer   keyfile.Signer
	install  string
	mux      *http.ServeMux

	overviewMu sync.Mutex
	overview   overview
}

type Config struct {
	Pool     *pgxpool.Pool
	OIDC     OIDCConfig
	Commands *command.Service
	Agents   *agentauth.Auth
	Hub      *live.Hub
	Policies *policy.Service
	Master   []byte
	Signer   keyfile.Signer
	UI       http.Handler
	Install  string       // tham số cài agent, chưa kèm mã
	Codes    *guard.Guard // chặn dò mã kích hoạt máy
}

type apiError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *apiError) Error() string { return e.Message }

var (
	errUnauthenticated = &apiError{401, "unauthenticated", "Phiên đăng nhập không hợp lệ hoặc đã hết hạn."}
	errForbidden       = &apiError{403, "forbidden", "Vai trò của bạn không có quyền này."}
	errCSRF            = &apiError{403, "csrf", "Yêu cầu không đến từ dashboard."}
	errStepUp          = &apiError{403, "step_up_required", "Cần xác thực lại trước khi thực hiện thao tác này."}
	errNotFound        = &apiError{404, "not_found", "Không tìm thấy."}
)

func invalid(msg string) error  { return &apiError{400, "invalid", msg} }
func conflict(msg string) error { return &apiError{409, "conflict", msg} }

// request gom những gì một handler cần; mọi truy vấn chạy trên cùng transaction với nhật ký quản trị.
type request struct {
	*http.Request
	q     *db.Queries
	who   session
	after func() // chạy sau COMMIT
}

type route struct {
	roles  []string
	stepUp bool
	// audit rỗng nghĩa là không ghi nhật ký (chỉ dùng cho dữ liệu không nhạy cảm).
	fn func(*request) (result any, audit *Action, err error)
	// whole: chuyện của cả hệ thống, người chỉ được xem vài phòng ban thì không vào được.
	whole bool
}

func New(c Config) (*Server, error) {
	if len(c.OIDC.RequiredAMR) == 0 {
		return nil, errors.New("phải cấu hình ít nhất một giá trị amr cho MFA")
	}
	s := &Server{pool: c.Pool, oidc: c.OIDC, commands: c.Commands, agents: c.Agents, hub: c.Hub, policies: c.Policies, master: c.Master, signer: c.Signer, install: c.Install, codes: c.Codes, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /auth/callback", s.handleCallback)
	s.mux.HandleFunc("POST /auth/machine", s.handleActivate)
	s.mux.HandleFunc("GET /auth/gate.css", s.handleGateStyle)
	s.mux.HandleFunc("GET /ws/v1", s.handleWS)
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 404, map[string]any{"error": errNotFound}) })
	s.mux.Handle("/", s.onlyKnownMachines(c.UI))
	for pattern, rt := range s.routes() {
		s.mux.HandleFunc(pattern, s.wrap(rt))
	}
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) wrap(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result, err := s.run(r, rt)
		var api *apiError
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "22021" { // byte NUL hoặc UTF-8 hỏng trong dữ liệu gửi lên
			err = invalid("Dữ liệu có ký tự không hợp lệ.")
		}
		switch {
		case err == nil:
		case errors.As(err, &api):
			writeJSON(w, api.Status, map[string]any{"error": api})
			return
		default:
			slog.Error("API quản trị", "path", r.URL.Path, "err", err)
			writeJSON(w, 500, map[string]any{"error": &apiError{Code: "internal", Message: "Lỗi máy chủ."}})
			return
		}
		if result == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if f, ok := result.(file); ok {
			f.send(w)
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func (s *Server) run(r *http.Request, rt route) (result any, err error) {
	who, err := s.session(r)
	if err != nil {
		return nil, err
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(who.CSRF)) != 1 {
			return nil, errCSRF
		}
	}
	if !who.can(rt.roles) || rt.whole && who.scoped() {
		slog.Warn("từ chối quyền", "user", who.UserID, "role", who.Role, "path", r.URL.Path)
		return nil, errForbidden
	}
	if rt.stepUp && time.Since(who.AuthTime) > stepUpWindow {
		return nil, errStepUp
	}
	req := &request{Request: r, who: who, after: func() {}}
	err = s.tx(r.Context(), who, func(q *db.Queries) error {
		req.q = q
		var audit *Action
		if result, audit, err = rt.fn(req); err != nil || audit == nil {
			return err
		}
		audit.ActorID, audit.SourceIP = who.UserID, sourceIP(r)
		return Record(r.Context(), q, *audit)
	})
	if err != nil {
		return nil, err
	}
	req.after()
	return result, nil
}

// tx chạy fn với đúng phần dữ liệu người này được thấy.
func (s *Server) tx(ctx context.Context, who session, fn func(*db.Queries) error) error {
	return store.Tx(ctx, s.pool, func(q *db.Queries) error {
		if who.scoped() {
			if err := q.EnterScope(ctx, who.Departments); err != nil {
				return err
			}
		}
		return fn(q)
	})
}

func decode(r *request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalid("Nội dung JSON không hợp lệ: " + err.Error())
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalid("Thừa dữ liệu sau JSON.")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func sourceIP(r *http.Request) netip.Addr { return guard.IP(r.RemoteAddr) }
