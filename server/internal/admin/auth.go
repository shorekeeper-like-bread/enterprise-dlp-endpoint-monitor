package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	sessionCookie = "__Host-dlp_session"
	loginCookie   = "__Host-dlp_login"
	sessionTTL    = 8 * time.Hour
	stepUpWindow  = 5 * time.Minute
	idpRetry      = 3 * time.Second
)

type OIDCConfig struct {
	Issuer, ClientID, ClientSecret, RedirectURL string
	// RequiredAMR: ID token phải có ít nhất một giá trị này, nếu không thì chưa qua MFA chống phishing.
	RequiredAMR []string
}

type login struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	amr      []string
}

// provider nối tới IdP ở lần đăng nhập đầu tiên: IdP hỏng không được kéo theo cổng nhận log và lệnh khóa.
func (s *Server) provider() (*login, error) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.login != nil {
		return s.login, nil
	}
	// Ai cũng phải chờ ở khóa này, nên IdP vừa hỏng thì trả lỗi ngay thay vì để từng người chờ hết giờ.
	if time.Since(s.loginBad) < idpRetry {
		return nil, errors.New("vừa thử nối IdP không được")
	}
	c := s.oidc
	// Context nền: provider giữ nó để tải lại JWKS về sau.
	provider, err := oidc.NewProvider(oidc.ClientContext(context.Background(), &http.Client{Timeout: 10 * time.Second}), c.Issuer)
	if err != nil {
		s.loginBad = time.Now()
		return nil, err
	}
	s.login = &login{
		oauth: oauth2.Config{
			ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: provider.Endpoint(), RedirectURL: c.RedirectURL,
			Scopes: []string{oidc.ScopeOpenID, "email"},
		},
		verifier: provider.Verifier(&oidc.Config{ClientID: c.ClientID}), amr: c.RequiredAMR,
	}
	return s.login, nil
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) []byte { h := sha256.Sum256([]byte(t)); return h[:] }

func setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration, mode http.SameSite) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: mode, MaxAge: int(maxAge.Seconds())}
	if value == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

type loginState struct{ State, Nonce, Verifier, Next string }

// localPath chỉ nhận đường dẫn trong chính dashboard, để ?next= không thành cửa chuyển hướng ra ngoài.
func localPath(p string) string {
	if u, err := url.Parse(p); err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return "/"
	}
	return p
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.machine(w, r); !ok {
		return
	}
	login, err := s.provider()
	if err != nil {
		slog.Error("không nối được OIDC", "err", err)
		http.Error(w, "Máy chủ đăng nhập đang không phản hồi. Thử lại sau.", http.StatusServiceUnavailable)
		return
	}
	st := loginState{randomToken(), randomToken(), oauth2.GenerateVerifier(), localPath(r.URL.Query().Get("next"))}
	raw, _ := json.Marshal(st)
	// Lax vì IdP chuyển hướng về từ site khác.
	setCookie(w, loginCookie, base64.RawURLEncoding.EncodeToString(raw), 10*time.Minute, http.SameSiteLaxMode)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)}
	if r.URL.Query().Has("reauth") {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	} else {
		// Có max_age thì IdP bắt buộc trả auth_time.
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "28800"))
	}
	http.Redirect(w, r, login.oauth.AuthCodeURL(st.State, opts...), http.StatusFound)
}

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	// Kiểm máy trước, để người lạ không bắt được server gọi ra IdP.
	machine, ok := s.machine(w, r)
	if !ok {
		return
	}
	user, authTime, next, err := s.finishLogin(r)
	setCookie(w, loginCookie, "", 0, http.SameSiteLaxMode)
	var api *apiError
	if errors.As(err, &api) {
		slog.Warn("đăng nhập bị từ chối", "ip", r.RemoteAddr, "err", err)
		s.gate(w, api.Status, gatePage{Error: api.Message, Retry: true})
		return
	}
	if err != nil {
		slog.Warn("đăng nhập thất bại", "ip", r.RemoteAddr, "err", err)
		http.Error(w, "Đăng nhập không thành công. Tài khoản cần có quyền quản trị và xác thực MFA.", http.StatusForbidden)
		return
	}
	if machine != nil && machine.UserID != user.ID {
		slog.Warn("đăng nhập trên máy của tài khoản khác", "ip", r.RemoteAddr, "user", user.ID, "machine", machine.ID)
		s.gate(w, 403, gatePage{Error: "Máy tính này được cấp cho tài khoản khác. Đăng nhập bằng đúng tài khoản đó, hoặc nhập mã chủ hệ thống cấp cho bạn.", Retry: true})
		return
	}
	token := randomToken()
	err = store.Tx(r.Context(), s.pool, func(q *db.Queries) error {
		if err := q.CreateSession(r.Context(), db.CreateSessionParams{
			TokenSha256: hashToken(token), UserID: user.ID, CsrfToken: randomToken(), AuthTime: authTime,
			ExpiresAt: time.Now().Add(sessionTTL),
		}); err != nil {
			return err
		}
		if machine != nil {
			if err := q.TouchConsoleMachine(r.Context(), machine.ID); err != nil {
				return err
			}
		}
		return Record(r.Context(), q, Action{ActorID: user.ID, Name: "session.login", TargetType: "user", TargetID: user.ID.String(), SourceIP: sourceIP(r)})
	})
	if err != nil {
		slog.Error("tạo phiên", "err", err)
		http.Error(w, "Lỗi máy chủ", http.StatusInternalServerError)
		return
	}
	setCookie(w, sessionCookie, token, sessionTTL, http.SameSiteStrictMode)
	if c, err := r.Cookie(machineCookie); err == nil && machine != nil {
		setCookie(w, machineCookie, c.Value, machineTTL, http.SameSiteLaxMode) // gia hạn
	}
	// Không dùng 302: trong chuỗi chuyển hướng bắt đầu từ IdP, trình duyệt không gửi cookie Strict.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=%s"><title>Đang vào hệ thống</title>`, html.EscapeString(next))
}

func (s *Server) finishLogin(r *http.Request) (db.User, time.Time, string, error) {
	fail := func(err error) (db.User, time.Time, string, error) { return db.User{}, time.Time{}, "", err }
	login, err := s.provider()
	if err != nil {
		return fail(err)
	}
	c, err := r.Cookie(loginCookie)
	if err != nil {
		return fail(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(c.Value)
	var st loginState
	if err := json.Unmarshal(raw, &st); err != nil || st.State == "" || r.URL.Query().Get("state") != st.State {
		return fail(errors.New("state không khớp"))
	}
	token, err := login.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return fail(err)
	}
	rawID, _ := token.Extra("id_token").(string)
	id, err := login.verifier.Verify(r.Context(), rawID)
	if err != nil {
		return fail(err)
	}
	var claims struct {
		AMR           []string `json:"amr"`
		AuthTime      int64    `json:"auth_time"`
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
	}
	if err := id.Claims(&claims); err != nil {
		return fail(err)
	}
	if id.Nonce != st.Nonce {
		return fail(errors.New("nonce không khớp"))
	}
	if !slices.ContainsFunc(claims.AMR, func(m string) bool { return slices.Contains(login.amr, m) }) {
		return fail(errors.New("ID token không có amr MFA yêu cầu"))
	}
	authTime := time.Unix(claims.AuthTime, 0)
	if claims.AuthTime == 0 || authTime.After(time.Now().Add(time.Minute)) {
		return fail(errors.New("ID token thiếu auth_time hợp lệ"))
	}
	q := db.New(s.pool)
	user, err := q.GetActiveAdminBySubject(r.Context(), &id.Subject)
	if errors.Is(err, pgx.ErrNoRows) && claims.EmailVerified && claims.Email != "" {
		// Chủ thêm người bằng email; lần đầu đăng nhập thì gắn luôn danh tính của IdP, từ đó email không còn tác dụng.
		user, err = q.LinkAdminByEmail(r.Context(), db.LinkAdminByEmailParams{Subject: id.Subject, Email: claims.Email})
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fail(errors.New("tài khoản " + id.Subject + " không phải quản trị viên"))
	}
	if err != nil {
		return fail(err)
	}
	managed, err := q.HasOwner(r.Context())
	if err == nil && managed && !slices.Contains(managedRoles, *user.AdminRole) {
		err = &apiError{403, "forbidden", "Tài khoản này chưa được chủ hệ thống cho xem."}
	}
	return user, authTime, localPath(st.Next), err
}

type session struct {
	UserID   uuid.UUID
	Name     string
	Role     string
	CSRF     string
	AuthTime time.Time
	// Managed: hệ thống đã có chủ, nên chỉ máy và tài khoản chủ thêm mới vào được.
	Managed     bool
	Machine     uuid.UUID
	Departments []string // phòng ban được xem, bỏ qua với chủ
}

func (w session) can(roles []string) bool { return w.Role == owner || slices.Contains(roles, w.Role) }

func (w session) scoped() bool { return w.Managed && w.Role != owner }

// same: quyền không đổi so với lúc trước.
func (w session) same(b session) bool {
	return w.Role == b.Role && w.Managed == b.Managed && w.Machine == b.Machine && slices.Equal(w.Departments, b.Departments)
}

func (s *Server) session(r *http.Request) (session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, errUnauthenticated
	}
	row, err := db.New(s.pool).GetSession(r.Context(), db.GetSessionParams{TokenSha256: hashToken(c.Value), MachineSha256: machineHash(r)})
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && row.AdminRole == nil) {
		return session{}, errUnauthenticated
	}
	if err != nil {
		return session{}, err
	}
	who := session{UserID: row.UserID, Name: row.DisplayName, Role: *row.AdminRole, CSRF: row.CsrfToken, AuthTime: row.AuthTime, Managed: row.Managed, Departments: row.ScopeDepartments}
	if who.Managed {
		if row.MachineID == nil {
			return session{}, errMachine
		}
		if !slices.Contains(managedRoles, who.Role) {
			return session{}, errUnauthenticated
		}
		who.Machine = *row.MachineID
	}
	return who, nil
}
