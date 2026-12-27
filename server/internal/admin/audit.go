package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/verify"
)

const (
	defaultRange = 24 * time.Hour
	exportRows   = 10_000
	minQuery     = 3 // chỉ mục trigram cần ít nhất 3 ký tự
)

type eventView struct {
	EventID    uuid.UUID       `json:"event_id"`
	Stream     string          `json:"stream"`
	Seq        int64           `json:"seq"`
	DeviceID   uuid.UUID       `json:"device_id"`
	Hostname   string          `json:"hostname,omitempty"`
	OwnerName  *string         `json:"owner_name"`
	ReceivedAt time.Time       `json:"received_at"`
	OccurredAt time.Time       `json:"occurred_at"`
	EventType  string          `json:"event_type"`
	Category   string          `json:"category"`
	Severity   int16           `json:"severity"`
	RiskScore  int16           `json:"risk_score"`
	RuleIDs    []string        `json:"rule_ids"`
	IncidentID *uuid.UUID      `json:"incident_id"`
	Details    json.RawMessage `json:"details"`
}

func viewEvent(a db.AuditRow) eventView {
	return eventView{
		EventID: a.EventID, Stream: a.Stream, Seq: a.Seq, DeviceID: a.DeviceID, Hostname: a.Hostname, OwnerName: a.OwnerName,
		ReceivedAt: a.ReceivedAt, OccurredAt: a.OccurredAt, EventType: a.EventType, Category: a.Category, Severity: a.Severity,
		RiskScore: a.RiskScore, RuleIDs: a.RuleIds, IncidentID: a.IncidentID, Details: a.Details,
	}
}

func viewStored(p db.InsertAuditLogsParams) eventView {
	return eventView{
		EventID: p.EventID, Stream: p.Stream, Seq: p.Seq, DeviceID: p.DeviceID, ReceivedAt: p.ReceivedAt, OccurredAt: p.OccurredAt,
		EventType: p.EventType, Category: p.Category, Severity: p.Severity, RiskScore: p.RiskScore, RuleIDs: p.RuleIds,
		IncidentID: p.IncidentID, Details: p.Details,
	}
}

// webAccess: nhật ký web nhạy cảm hơn log an ninh nên cần vai trò hẹp hơn và lý do được ghi lại.
func webAccess(r *request) (string, error) {
	if !r.who.can(webViewers) {
		return "", errForbidden
	}
	// Header chỉ chở được ASCII nên dashboard gửi lý do dạng percent-encoding.
	raw, err := url.PathUnescape(r.Header.Get("X-Access-Reason"))
	if err != nil || !utf8.ValidString(raw) {
		return "", invalid("Header X-Access-Reason không hợp lệ.")
	}
	return reason(raw)
}

func parseCursor(s string) (*db.AuditCursor, error) {
	raw, _ := base64.RawURLEncoding.DecodeString(s)
	parts := strings.Split(string(raw), "|")
	if len(parts) == 3 {
		us, err1 := strconv.ParseInt(parts[0], 10, 64)
		id, err2 := uuid.Parse(parts[1])
		seq, err3 := strconv.ParseInt(parts[2], 10, 64)
		if errors.Join(err1, err2, err3) == nil {
			return &db.AuditCursor{ReceivedAt: time.UnixMicro(us), DeviceID: id, Seq: seq}, nil
		}
	}
	return nil, invalid("Cursor không hợp lệ.")
}

func cursorOf(a db.AuditLog) string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d|%s|%d", a.ReceivedAt.UnixMicro(), a.DeviceID, a.Seq))
}

func auditFilter(r *request) (f db.AuditFilter, err error) {
	v := r.URL.Query()
	f = db.AuditFilter{Stream: chain.StreamSecurity, Limit: pageSize, To: time.Now().Add(time.Minute)}
	at := func(name string, into *time.Time) error {
		if s := v.Get(name); s != "" {
			t, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return invalid(name + " phải theo dạng 2026-01-18T03:00:00Z.")
			}
			*into = t
		}
		return nil
	}
	id := func(name string, into **uuid.UUID) error {
		if s := v.Get(name); s != "" {
			u, err := uuid.Parse(s)
			if err != nil {
				return invalid(name + " phải là UUID.")
			}
			*into = &u
		}
		return nil
	}
	if err = errors.Join(at("to", &f.To)); err != nil {
		return f, err
	}
	f.From = f.To.Add(-defaultRange)
	for _, e := range []error{at("from", &f.From), id("device_id", &f.DeviceID), id("user_id", &f.UserID), id("incident_id", &f.IncidentID)} {
		if e != nil {
			return f, e
		}
	}
	if s := v.Get("stream"); s != "" {
		if s != chain.StreamSecurity && s != chain.StreamWeb {
			return f, invalid("stream phải là SECURITY hoặc WEB.")
		}
		f.Stream = s
	}
	if s := v.Get("min_severity"); s != "" {
		n, err := strconv.ParseInt(s, 10, 16)
		if err != nil || n < 0 || n > 3 {
			return f, invalid("min_severity phải từ 0 tới 3.")
		}
		f.MinSeverity = int16(n)
	}
	f.Categories, f.Group = v["category"], v.Get("group")
	if f.Text = strings.TrimSpace(v.Get("q")); f.Text != "" && utf8.RuneCountInString(f.Text) < minQuery {
		return f, invalid("Từ khóa cần ít nhất 3 ký tự.")
	}
	if !utf8.ValidString(f.Text+f.Group+strings.Join(f.Categories, "")) || strings.Contains(f.Text+f.Group+strings.Join(f.Categories, ""), "\x00") {
		return f, invalid("Bộ lọc có ký tự không hợp lệ.")
	}
	if s := v.Get("cursor"); s != "" {
		if f.Before, err = parseCursor(s); err != nil {
			return f, err
		}
	}
	if f.UserID != nil {
		f.UserDevices, err = r.q.ListUserDevices(r.Context(), *f.UserID)
	}
	return f, err
}

func (s *Server) search(r *request, f db.AuditFilter) ([]db.AuditRow, error) {
	if err := r.q.LimitStatement(r.Context()); err != nil {
		return nil, err
	}
	rows, err := r.q.SearchAudit(r.Context(), f)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" {
		return nil, &apiError{422, "too_slow", "Tìm quá lâu. Hãy thu hẹp khoảng thời gian hoặc chọn máy cụ thể."}
	}
	return rows, err
}

func page(rows []db.AuditRow) map[string]any {
	items, next := make([]eventView, len(rows)), ""
	for i, a := range rows {
		items[i] = viewEvent(a)
	}
	if len(rows) == pageSize {
		next = cursorOf(rows[len(rows)-1].AuditLog)
	}
	return map[string]any{"items": items, "next_cursor": next}
}

// queryLog là điều kiện tìm để ghi nhật ký quản trị.
func queryLog(r *request) string {
	v := r.URL.Query()
	v.Del("cursor")
	return strings.ToValidUTF8(strings.ReplaceAll(v.Encode(), "\x00", ""), "")
}

func (s *Server) searchAudit(r *request) (any, *Action, error) {
	f, why, err := s.auditRequest(r)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.search(r, f)
	return page(rows), &Action{Name: "audit.search", TargetType: "audit_logs", TargetID: queryLog(r), Reason: why}, err
}

func (s *Server) auditRequest(r *request) (f db.AuditFilter, why string, err error) {
	if f, err = auditFilter(r); err == nil && f.Stream == chain.StreamWeb {
		why, err = webAccess(r)
	}
	return f, why, err
}

func (s *Server) exportAudit(r *request) (any, *Action, error) {
	f, why, err := s.auditRequest(r)
	if err != nil {
		return nil, nil, err
	}
	f.Limit = exportRows
	rows, err := s.search(r, f)
	if err != nil {
		return nil, nil, err
	}
	var b bytes.Buffer
	b.WriteString("\uFEFF") // để Excel nhận ra UTF-8
	w := csv.NewWriter(&b)
	w.Write([]string{"received_at", "occurred_at", "hostname", "owner", "category", "event_type", "severity", "risk_score", "rules", "details", "event_id", "seq"})
	for _, a := range rows {
		owner := ""
		if a.OwnerName != nil {
			owner = *a.OwnerName
		}
		row := []string{
			chain.Time(a.ReceivedAt), chain.Time(a.OccurredAt), a.Hostname, owner, a.Category, a.EventType, severityNames[a.Severity],
			strconv.Itoa(int(a.RiskScore)), strings.Join(a.RuleIds, " "), string(a.Details), a.EventID.String(), strconv.FormatInt(a.Seq, 10),
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		w.Write(row)
	}
	w.Flush()
	return file{"text/csv; charset=utf-8", "nhat-ky-" + time.Now().UTC().Format("20060102-150405") + ".csv", b.Bytes()},
		&Action{Name: "audit.export", TargetType: "audit_logs", TargetID: queryLog(r), Reason: why}, w.Error()
}

var severityNames = []string{"INFO", "WARNING", "HIGH", "CRITICAL"}

// csvSafe chặn Excel coi dữ liệu từ máy nhân viên là công thức.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *Server) eventByID(r *request) (db.AuditLog, string, error) {
	id, err := pathID(r)
	if err != nil {
		return db.AuditLog{}, "", err
	}
	a, err := r.q.GetEvent(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, "", errNotFound
	}
	why := ""
	if err == nil && a.Stream == chain.StreamWeb {
		why, err = webAccess(r)
	}
	return a, why, err
}

func (s *Server) getEvent(r *request) (any, *Action, error) {
	a, why, err := s.eventByID(r)
	if err != nil {
		return nil, nil, err
	}
	d, err := r.q.GetDevice(r.Context(), a.DeviceID)
	if err != nil {
		return nil, nil, err
	}
	row := db.AuditRow{AuditLog: a, Hostname: d.Hostname}
	if d.OwnerUserID != nil {
		name, err := r.q.GetOwner(r.Context(), *d.OwnerUserID)
		if err != nil {
			return nil, nil, err
		}
		row.OwnerName = &name
	}
	return map[string]any{
		"event": viewEvent(row), "payload": string(a.PayloadRaw), "batch_id": a.BatchID,
		"prev_hash": fmt.Sprintf("%x", a.PrevHash), "event_hash": fmt.Sprintf("%x", a.EventHash),
	}, &Action{Name: "audit.view", TargetType: "audit_event", TargetID: a.EventID.String(), Reason: why}, nil
}

func (s *Server) verifyEvent(r *request) (any, *Action, error) {
	a, why, err := s.eventByID(r)
	if err != nil {
		return nil, nil, err
	}
	result, err := verify.Event(r.Context(), r.q, a)
	return result, &Action{Name: "audit.verify", TargetType: "audit_event", TargetID: a.EventID.String(), Reason: why}, err
}

func (s *Server) webVisits(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	why, err := webAccess(r)
	if err != nil {
		return nil, nil, err
	}
	f, err := auditFilter(r)
	if err != nil {
		return nil, nil, err
	}
	f.Stream, f.DeviceID, f.Categories, f.Group, f.MinSeverity = chain.StreamWeb, &id, nil, "", 0
	rows, err := s.search(r, f)
	if err != nil {
		return nil, nil, err
	}
	out := page(rows)
	if f.Before == nil {
		sum, err := r.q.WebCategorySummary(r.Context(), db.WebCategorySummaryParams{DeviceID: id, FromAt: f.From, ToAt: f.To})
		if err != nil {
			return nil, nil, err
		}
		out["summary"] = jsonList(sum, func(c db.WebCategorySummaryRow) map[string]any {
			return map[string]any{"category": c.Category, "visits": c.Visits, "active_s": c.ActiveS}
		})
	}
	return out, &Action{Name: "device.view_web", TargetType: "device", TargetID: id.String(), Reason: why}, nil
}

func (s *Server) systemChanges(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	f, err := auditFilter(r)
	if err != nil {
		return nil, nil, err
	}
	f.Stream, f.DeviceID, f.Categories = chain.StreamSecurity, &id, []string{"SYSTEM_CHANGE"}
	rows, err := s.search(r, f)
	return page(rows), &Action{Name: "device.view_system_changes", TargetType: "device", TargetID: id.String()}, err
}

func jsonList[T, V any](in []T, fn func(T) V) []V {
	out := make([]V, len(in))
	for i, v := range in {
		out[i] = fn(v)
	}
	return out
}

type overview struct {
	at   time.Time
	data map[string]any
}

// overview chỉ có số đếm nên mọi vai trò xem được; giữ 15 giây để nhiều màn hình mở cùng lúc không dồn vào DB.
func (s *Server) getOverview(r *request) (any, *Action, error) {
	if r.who.scoped() {
		// Bản dùng chung là số của cả hệ thống. Báo động của máy chủ cũng chỉ dành cho chủ.
		data, err := countOverview(r, nil)
		return data, nil, err
	}
	s.overviewMu.Lock()
	defer s.overviewMu.Unlock()
	if time.Since(s.overview.at) < 15*time.Second {
		return s.overview.data, nil, nil
	}
	alerts, err := r.q.ListFleetAlerts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	data, err := countOverview(r, alerts)
	if err == nil {
		s.overview = overview{time.Now(), data}
	}
	return data, nil, err
}

func countOverview(r *request, alerts []db.ListFleetAlertsRow) (map[string]any, error) {
	c, err := r.q.OverviewCounts(r.Context())
	if err != nil {
		return nil, err
	}
	hours, err := r.q.HourlyEvents(r.Context(), time.Now().Truncate(time.Hour).Add(-23*time.Hour))
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"open_incidents": c.OpenIncidents, "open_critical": c.OpenCritical, "broken_chains": c.BrokenChains,
		"alerts": jsonList(alerts, func(a db.ListFleetAlertsRow) map[string]any {
			return map[string]any{"id": a.ID, "summary": a.Summary, "created_at": a.CreatedAt}
		}),
		"hourly": jsonList(hours, func(h db.HourlyEventsRow) map[string]any {
			return map[string]any{"hour": h.Hour, "severity": h.Severity, "events": h.Events}
		}),
	}, nil
}

// file là phản hồi tải về thay vì JSON.
type file struct {
	mime, name string
	body       []byte
}

func (f file) send(w http.ResponseWriter) {
	w.Header().Set("Content-Type", f.mime)
	w.Header().Set("Content-Disposition", `attachment; filename="`+f.name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))
	w.Write(f.body)
}
