package admin

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base32"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

// Khi hệ thống đã có chủ, chỉ trình duyệt đã kích hoạt bằng mã chủ cấp mới nhận được giao diện web.
// Máy khác chỉ thấy trang nhập mã, không tải được cả mã nguồn của dashboard.

const (
	machineCookie = "__Host-dlp_machine"
	machineTTL    = 400 * 24 * time.Hour // mức tối đa trình duyệt cho phép, gia hạn mỗi lần đăng nhập
	codeTTL       = 24 * time.Hour
)

var (
	managedRoles = []string{owner, viewer, analyst, responder} // vai trò dùng được khi hệ thống đã có chủ
	errMachine   = &apiError{401, "machine_required", "Máy tính này chưa được chủ hệ thống cho mở giao diện quản lý."}

	//go:embed gate.html
	gateHTML string
	//go:embed gate.css
	gateCSS      []byte
	gateTemplate = template.Must(template.New("").Parse(gateHTML))
)

type gatePage struct {
	Code, Error string
	Retry       bool // máy đã được cấp, chỉ sai tài khoản
}

func (s *Server) gate(w http.ResponseWriter, status int, p gatePage) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := gateTemplate.Execute(w, p); err != nil {
		slog.Error("trang nhập mã máy", "err", err)
	}
}

func (s *Server) handleGateStyle(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(gateCSS)
}

// machineHash trả nil nếu trình duyệt không có cookie máy; NULL không khớp hàng nào trong DB.
func machineHash(r *http.Request) []byte {
	c, err := r.Cookie(machineCookie)
	if err != nil {
		return nil
	}
	return hashToken(c.Value)
}

// machine trả máy đang mở web, nil nếu hệ thống chưa có chủ. Máy lạ thì trả trang nhập mã và ok = false.
func (s *Server) machine(w http.ResponseWriter, r *http.Request) (m *db.GetConsoleMachineRow, ok bool) {
	q := db.New(s.pool)
	managed, err := q.HasOwner(r.Context())
	if err == nil && !managed {
		return nil, true
	}
	var row db.GetConsoleMachineRow
	if err == nil {
		row, err = q.GetConsoleMachine(r.Context(), machineHash(r))
	}
	switch {
	case err == nil:
		return &row, true
	case errors.Is(err, pgx.ErrNoRows):
		var p gatePage
		if r.URL.Path != "/auth/callback" { // ở đó code là mã của IdP
			p.Code = r.URL.Query().Get("code")
		}
		s.gate(w, http.StatusForbidden, p)
	default:
		slog.Error("kiểm máy mở web", "err", err)
		http.Error(w, "Lỗi máy chủ", http.StatusInternalServerError)
	}
	return nil, false
}

func (s *Server) onlyKnownMachines(ui http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.machine(w, r); ok {
			ui.ServeHTTP(w, r)
		}
	})
}

// newMachineCode: 60 bit ngẫu nhiên, dùng một lần trong 24 giờ, đủ ngắn để đọc qua điện thoại.
func newMachineCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	c := base32.StdEncoding.EncodeToString(b)[:12]
	return c[:4] + "-" + c[4:8] + "-" + c[8:]
}

func normalizeCode(c string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= '2' && r <= '7' {
			return r
		}
		return -1
	}, strings.ToUpper(c))
}

func (s *Server) handleActivate(w http.ResponseWriter, r *http.Request) {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		s.gate(w, http.StatusForbidden, gatePage{Error: "Yêu cầu không đến từ trang này. Hãy mở lại trang và nhập mã."})
		return
	}
	ip := sourceIP(r)
	if wait := s.codes.Enter(ip); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		s.gate(w, http.StatusTooManyRequests, gatePage{Error: fmt.Sprintf("Thử sai quá nhiều lần. Đợi %d phút rồi thử lại.", int(wait.Minutes())+1)})
		return
	}
	wrong := false
	defer func() { s.codes.Done(ip, wrong) }()
	code, token := normalizeCode(r.PostFormValue("code")), randomToken()
	err := store.Tx(r.Context(), s.pool, func(q *db.Queries) error {
		m, err := q.ActivateConsoleMachine(r.Context(), db.ActivateConsoleMachineParams{TokenSha256: hashToken(token), CodeSha256: hashToken(code)})
		if err != nil {
			return err
		}
		return Record(r.Context(), q, Action{ActorID: m.UserID, Name: "console_machine.activate", TargetType: "console_machine", TargetID: m.ID.String(), SourceIP: ip})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		wrong = true
		slog.Warn("mã kích hoạt máy sai", "ip", ip)
		s.gate(w, http.StatusForbidden, gatePage{Error: "Mã không đúng, đã dùng hoặc đã hết hạn. Xin chủ hệ thống cấp mã mới."})
		return
	}
	if err != nil {
		slog.Error("kích hoạt máy", "err", err)
		http.Error(w, "Lỗi máy chủ", http.StatusInternalServerError)
		return
	}
	// Lax: lúc quay về từ trang đăng nhập của IdP vẫn cần cookie này để biết máy nào đang đăng nhập.
	setCookie(w, machineCookie, token, machineTTL, http.SameSiteLaxMode)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// NewMachine cấp một mã kích hoạt cho tài khoản. Mã chỉ hiện một lần.
func NewMachine(ctx context.Context, q *db.Queries, user uuid.UUID, name string) (id uuid.UUID, code string, expires time.Time, err error) {
	id, code, expires = uuid.Must(uuid.NewV7()), newMachineCode(), time.Now().Add(codeTTL)
	err = q.CreateConsoleMachine(ctx, db.CreateConsoleMachineParams{ID: id, UserID: user, Name: name, CodeSha256: hashToken(normalizeCode(code)), CodeExpiresAt: &expires})
	return id, code, expires, err
}
