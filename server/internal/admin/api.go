package admin

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"congty.vn/dlp/server/internal/command"
	"congty.vn/dlp/server/internal/enroll"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	onlineWindow = 45 * time.Second
	pageSize     = 200
	fleetPage    = 1000
	maxTokenUses = 1000
	maxTokenDays = 90
)

func (s *Server) routes() map[string]route {
	managers, ownerOnly := []string{policyAdmin}, []string{owner}
	policyReaders := []string{analyst, responder, policyAdmin, auditor}
	return map[string]route{
		"GET /api/v1/me":                                   {roles: everyone, fn: s.me},
		"POST /api/v1/logout":                              {roles: everyone, fn: s.logout},
		"GET /api/v1/devices":                              {roles: everyone, fn: s.listDevices},
		"GET /api/v1/devices/{id}":                         {roles: everyone, fn: s.getDevice},
		"POST /api/v1/devices/{id}/approve":                {roles: managers, stepUp: true, fn: s.approveDevice},
		"POST /api/v1/devices/{id}/revoke":                 {roles: []string{policyAdmin, responder}, stepUp: true, fn: s.closeDevice("revoked")},
		"POST /api/v1/devices/{id}/retire":                 {roles: managers, stepUp: true, fn: s.closeDevice("retired")},
		"POST /api/v1/devices/{id}/lock-commands":          {roles: []string{responder}, stepUp: true, fn: s.issueLock},
		"GET /api/v1/lock-commands/{id}":                   {roles: investigators, fn: s.getLock},
		"POST /api/v1/lock-commands/{id}/cancel":           {roles: []string{responder}, stepUp: true, fn: s.cancelLock},
		"GET /api/v1/overview":                             {roles: everyone, fn: s.getOverview},
		"GET /api/v1/devices/{id}/lock-commands":           {roles: investigators, fn: s.deviceLocks},
		"POST /api/v1/devices/{id}/recovery-codes":         {roles: []string{responder}, stepUp: true, fn: s.recoveryCode},
		"GET /api/v1/devices/{id}/web-visits":              {roles: webViewers, fn: s.webVisits},
		"GET /api/v1/devices/{id}/system-changes":          {roles: investigators, fn: s.systemChanges},
		"POST /api/v1/lock-approvals":                      {roles: []string{responder}, stepUp: true, fn: s.approveLocks},
		"GET /api/v1/audit-events":                         {roles: investigators, fn: s.searchAudit},
		"GET /api/v1/audit-events/export":                  {roles: investigators, fn: s.exportAudit},
		"GET /api/v1/audit-events/{id}":                    {roles: investigators, fn: s.getEvent},
		"GET /api/v1/audit-events/{id}/verify":             {roles: investigators, fn: s.verifyEvent},
		"GET /api/v1/incidents":                            {roles: investigators, fn: s.listIncidents},
		"GET /api/v1/incidents/{id}":                       {roles: investigators, fn: s.getIncident},
		"PATCH /api/v1/incidents/{id}":                     {roles: webViewers, fn: s.patchIncident},
		"POST /api/v1/incidents/{id}/notes":                {roles: webViewers, fn: s.addNote},
		"GET /api/v1/incidents/{id}/timeline":              {roles: investigators, fn: s.incidentTimeline},
		"GET /api/v1/incidents/{id}/evidence":              {roles: investigators, fn: s.evidence},
		"GET /api/v1/admins":                               {roles: investigators, fn: s.listAdminNames},
		"GET /api/v1/employees":                            {roles: []string{analyst, responder, policyAdmin, auditor}, fn: s.listEmployees},
		"POST /api/v1/employees":                           {roles: managers, fn: s.createEmployee},
		"POST /api/v1/employees/{id}/notice-ack":           {roles: managers, fn: s.ackNotice},
		"POST /api/v1/enrollment-tokens":                   {roles: managers, stepUp: true, fn: s.createToken},
		"GET /api/v1/rules":                                {roles: policyReaders, whole: true, fn: s.listRules},
		"POST /api/v1/rules":                               {roles: managers, stepUp: true, fn: s.saveRule},
		"GET /api/v1/rules/{id}":                           {roles: policyReaders, whole: true, fn: s.ruleHistory},
		"GET /api/v1/policy-bundles":                       {roles: policyReaders, whole: true, fn: s.listBundles},
		"POST /api/v1/policy-bundles":                      {roles: managers, stepUp: true, fn: s.publishBundle},
		"PATCH /api/v1/policy-bundles/{id}":                {roles: managers, stepUp: true, fn: s.setRollout},
		"GET /api/v1/releases":                             {roles: policyReaders, whole: true, fn: s.listReleases},
		"PATCH /api/v1/releases/{id}":                      {roles: managers, stepUp: true, fn: s.setReleaseRollout},
		"POST /api/v1/devices/{id}/uninstall-tokens":       {roles: managers, stepUp: true, fn: s.uninstallToken},
		"POST /api/v1/devices/{id}/uninstall-permission":   {roles: managers, stepUp: true, whole: true, fn: s.allowUninstall},
		"DELETE /api/v1/devices/{id}/uninstall-permission": {roles: managers, whole: true, fn: s.forbidUninstall}, // chặn lại thì không bắt đăng nhập lại
		"POST /api/v1/fleet-alerts/{id}/ack":               {roles: []string{responder, policyAdmin}, whole: true, fn: s.ackAlert},
		"POST /api/v1/devices/{id}/assign":                 {roles: managers, stepUp: true, whole: true, fn: s.assignDevice},
		"POST /api/v1/devices/{id}/rename":                 {roles: managers, whole: true, fn: s.renameDevice},
		"GET /api/v1/enrollment-tokens":                    {roles: managers, whole: true, fn: s.listInstallCodes},
		"POST /api/v1/enrollment-tokens/{id}/revoke":       {roles: managers, stepUp: true, whole: true, fn: s.revokeInstallCode},
		"GET /api/v1/access":                               {roles: ownerOnly, fn: s.listAccess},
		"POST /api/v1/access/accounts":                     {roles: ownerOnly, stepUp: true, fn: s.addAccount},
		"PATCH /api/v1/access/accounts/{id}":               {roles: ownerOnly, stepUp: true, fn: s.patchAccount},
		"POST /api/v1/access/accounts/{id}/machines":       {roles: ownerOnly, stepUp: true, fn: s.addMachine},
		"POST /api/v1/access/machines/{id}/revoke":         {roles: ownerOnly, stepUp: true, fn: s.revokeMachine},
		"GET /api/v1/admin-actions":                        {roles: []string{auditor}, fn: s.listAdminActions},
	}
}

func pathID(r *request) (uuid.UUID, error) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		return id, errNotFound
	}
	return id, nil
}

func reason(s string) (string, error) {
	s = strings.TrimSpace(s)
	if n := utf8.RuneCountInString(s); n < 10 || n > 1000 || strings.Contains(s, "\x00") {
		return "", invalid("Lý do phải dài từ 10 tới 1000 ký tự.")
	}
	return s, nil
}

func (s *Server) me(r *request) (any, *Action, error) {
	return map[string]any{
		"user_id": r.who.UserID, "display_name": r.who.Name, "role": r.who.Role, "csrf_token": r.who.CSRF,
		"step_up_expires_at": r.who.AuthTime.Add(stepUpWindow), "departments": r.who.visible(),
	}, nil, nil
}

func (s *Server) logout(r *request) (any, *Action, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, nil, errUnauthenticated
	}
	return nil, &Action{Name: "session.logout", TargetType: "user", TargetID: r.who.UserID.String()}, r.q.DeleteSession(r.Context(), hashToken(c.Value))
}

type deviceView struct {
	ID            uuid.UUID  `json:"id"`
	Hostname      string     `json:"hostname"`
	Label         string     `json:"label"` // tên do chủ đặt, rỗng thì dùng hostname
	SerialNumber  string     `json:"serial_number"`
	Manufacturer  string     `json:"manufacturer"`
	Model         string     `json:"model"`
	LogonAccount  string     `json:"logon_account"` // tài khoản Windows đang dùng máy
	LogonName     string     `json:"logon_name"`
	CreatedAt     time.Time  `json:"created_at"`
	OwnerUserID   *uuid.UUID `json:"owner_user_id"`
	OwnerName     *string    `json:"owner_name"`
	Department    *string    `json:"department"`
	App           string     `json:"app"`     // ứng dụng đang dùng, rỗng nếu vai trò không được xem live
	Lost          bool       `json:"lost"`    // im lặng mà không báo tắt máy hay ngủ
	Removed       bool       `json:"removed"` // máy báo đã gỡ phần mềm rồi im hẳn
	OSPlatform    string     `json:"os_platform"`
	OSVersion     string     `json:"os_version"`
	AgentVersion  string     `json:"agent_version"`
	Capabilities  []string   `json:"capabilities"`
	InternalIP    *string    `json:"internal_ip"`
	EnrollState   string     `json:"enroll_state"`
	Online        bool       `json:"online"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
	LockState     string     `json:"lock_state"`
	LockID        *uuid.UUID `json:"lock_id"`
	LockPending   bool       `json:"lock_pending"` // có lệnh khóa chưa được ACK
	RiskScore     int16      `json:"risk_score"`
	PolicyVersion int64      `json:"policy_version"`

	RemovableUntil *time.Time `json:"removable_until"` // đang cho phép gỡ tới giờ này

	Hardware json.RawMessage `json:"hardware"`
}

type deviceDetail struct {
	deviceView
	Health       json.RawMessage  `json:"health"`
	Certificates []map[string]any `json:"certificates"`
}

func viewDevice(d db.Device) deviceView {
	v := deviceView{
		ID: d.ID, Hostname: d.Hostname, Label: d.Label, Hardware: d.Hardware, SerialNumber: d.SerialNumber, Manufacturer: d.Manufacturer, Model: d.Model,
		LogonAccount: d.LogonAccount, LogonName: d.LogonName, CreatedAt: d.CreatedAt, Department: d.Department, OwnerUserID: d.OwnerUserID, OSPlatform: d.OsPlatform,
		OSVersion: d.OsVersion, AgentVersion: d.AgentVersion, Capabilities: d.Capabilities, EnrollState: d.EnrollState,
		Online: d.LastSeenAt != nil && time.Since(*d.LastSeenAt) < onlineWindow, LastSeenAt: d.LastSeenAt,
		LockState: d.LockState, LockID: d.LockID, RiskScore: d.RiskScore, PolicyVersion: d.PolicyVersion,
	}
	if d.RemovableUntil != nil && d.RemovableUntil.After(time.Now()) {
		v.RemovableUntil = d.RemovableUntil
	}
	if d.InternalIp != nil {
		ip := d.InternalIp.String()
		v.InternalIP = &ip
	}
	return v
}

func (s *Server) listDevices(r *request) (any, *Action, error) {
	after := uuid.Nil
	if c := r.URL.Query().Get("cursor"); c != "" {
		var err error
		if after, err = uuid.Parse(c); err != nil {
			return nil, nil, invalid("Cursor không hợp lệ.")
		}
	}
	rows, err := r.q.ListFleet(r.Context(), db.ListFleetParams{AfterID: after, MaxRows: fleetPage})
	if err != nil {
		return nil, nil, err
	}
	next := ""
	if len(rows) == fleetPage {
		next = rows[len(rows)-1].Device.ID.String()
	}
	return map[string]any{
		"items": viewFleet(rows, r.who.can(investigators)), "next_cursor": next, "server_time": time.Now().UTC(),
	}, nil, nil
}

func viewFleet(rows []db.ListFleetRow, withApp bool) []deviceView {
	return jsonList(rows, func(f db.ListFleetRow) deviceView {
		v := viewDevice(f.Device)
		v.OwnerName, v.Lost, v.Removed, v.LockPending = f.OwnerName, f.Lost, f.Removed, f.LockPending
		if withApp && v.Online {
			v.App = f.App
		}
		return v
	})
}

func (s *Server) listEmployees(r *request) (any, *Action, error) {
	rows, err := r.q.ListEmployees(r.Context())
	return map[string]any{"items": jsonList(rows, func(e db.ListEmployeesRow) map[string]any {
		return map[string]any{"id": e.ID, "employee_code": e.EmployeeCode, "display_name": e.DisplayName, "department": e.Department, "notice_ack_at": e.NoticeAckAt}
	})}, nil, err
}

func (s *Server) getDevice(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	d, err := r.q.GetDevice(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	certs, err := r.q.ListCertificates(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	out := deviceDetail{deviceView: viewDevice(d), Health: json.RawMessage("null"), Certificates: jsonList(certs, func(c db.ListCertificatesRow) map[string]any {
		return map[string]any{"serial": c.SerialHex, "not_after": c.NotAfter, "revoked_at": c.RevokedAt}
	})}
	if d.OwnerUserID != nil {
		name, err := r.q.GetOwner(r.Context(), *d.OwnerUserID)
		if err != nil {
			return nil, nil, err
		}
		out.OwnerName = &name
	}
	if t, err := r.q.GetLiveTelemetry(r.Context(), id); err == nil {
		out.Health = t.Health
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	return out, &Action{Name: "device.view", TargetType: "device", TargetID: id.String()}, nil
}

func (s *Server) approveDevice(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		OwnerUserID uuid.UUID `json:"owner_user_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	acked, err := r.q.HasAckedNotice(r.Context(), body.OwnerUserID)
	if err != nil {
		return nil, nil, err
	}
	if !acked {
		return nil, nil, conflict("Nhân viên chưa xác nhận thông báo giám sát nên chưa kích hoạt máy được.")
	}
	old, err := s.replaceOld(r, id)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.ApproveDevice(r.Context(), db.ApproveDeviceParams{ID: id, OwnerUserID: body.OwnerUserID})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "devices_serial_live_idx" { // bản ghi cũ ở phòng ban người này không được xem
		return nil, nil, conflict("Số serial này đang thuộc một máy khác được giám sát. Chủ hệ thống phải xác nhận máy này.")
	}
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, conflict("Máy không ở trạng thái chờ duyệt.")
	}
	return nil, &Action{Name: "device.approve", TargetType: "device", TargetID: id.String(), Reason: strings.TrimPrefix(old, "; ")}, nil
}

// replaceOld cho nghỉ bản ghi cũ khi xác nhận một máy cài lại, trả phần ghi thêm vào nhật ký quản trị.
func (s *Server) replaceOld(r *request, id uuid.UUID) (string, error) {
	old, err := enroll.Replace(r.Context(), r.q, id)
	if errors.Is(err, enroll.ErrStillOnline) {
		return "", conflict("Máy cũ cùng số serial vẫn đang gửi tín hiệu, nên đây có thể là hai máy khác nhau. Kiểm tra lại, nếu đúng là một máy thì cho máy cũ nghỉ trước.")
	}
	if err != nil || len(old) == 0 {
		return "", err
	}
	why := ""
	for _, d := range old {
		why += "; máy cài lại, cho bản ghi cũ nghỉ: " + d.Hostname + " (" + d.ID.String() + ")"
	}
	r.after = func() {
		for _, d := range old {
			s.agents.Disconnect(d.ID)
			s.hub.DeviceChanged(d.ID)
		}
		s.hub.DeviceChanged(id)
	}
	return why, nil
}

func (s *Server) closeDevice(state string) func(*request) (any, *Action, error) {
	return func(r *request) (any, *Action, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, nil, err
		}
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decode(r, &body); err != nil {
			return nil, nil, err
		}
		why, err := reason(body.Reason)
		if err != nil {
			return nil, nil, err
		}
		n, err := r.q.CloseDevice(r.Context(), db.CloseDeviceParams{ID: id, NewState: state})
		if err != nil {
			return nil, nil, err
		}
		if n == 0 {
			return nil, nil, errNotFound
		}
		r.after = func() { s.agents.Disconnect(id) }
		return nil, &Action{Name: "device." + state, TargetType: "device", TargetID: id.String(), Reason: why}, r.q.RevokeCertificates(r.Context(), id)
	}
}

type lockView struct {
	ID              uuid.UUID       `json:"id"`
	DeviceID        uuid.UUID       `json:"device_id"`
	CommandSeq      int64           `json:"command_seq"`
	Action          string          `json:"action"`
	LockID          uuid.UUID       `json:"lock_id"`
	State           string          `json:"state"`
	Origin          string          `json:"origin"`
	Reason          string          `json:"reason"`
	RequestedBy     *uuid.UUID      `json:"requested_by"`
	RequestedByName *string         `json:"requested_by_name,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	ExpiresAt       time.Time       `json:"expires_at"`
	DeliveredAt     *time.Time      `json:"delivered_at"`
	AckedAt         *time.Time      `json:"acked_at"`
	Ack             json.RawMessage `json:"ack"`
}

func viewLock(c db.LockCommand) lockView {
	v := lockView{
		ID: c.ID, DeviceID: c.DeviceID, CommandSeq: c.CommandSeq, Action: c.Action, LockID: c.LockID, State: c.State, Origin: c.Origin, Reason: c.Reason,
		RequestedBy: c.RequestedBy, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, DeliveredAt: c.DeliveredAt, AckedAt: c.AckedAt,
	}
	if c.Ack != nil {
		v.Ack = c.Ack
	}
	return v
}

func (s *Server) issueLock(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	key := r.Header.Get("Idempotency-Key")
	if _, err := uuid.Parse(key); err != nil {
		return nil, nil, invalid("Header Idempotency-Key phải là UUID.")
	}
	var body struct {
		Action     string     `json:"action"`
		Reason     string     `json:"reason"`
		IncidentID *uuid.UUID `json:"incident_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	if body.Action != "SOFT_LOCK" && body.Action != "HARD_ISOLATE" && body.Action != "UNLOCK" {
		return nil, nil, invalid("action phải là SOFT_LOCK, HARD_ISOLATE hoặc UNLOCK.")
	}
	key = r.who.UserID.String() + ":" + key
	if old, err := r.q.GetLockCommandByIdempotencyKey(r.Context(), &key); err == nil {
		if old.DeviceID != id || old.Action != body.Action {
			return nil, nil, conflict("Idempotency-Key đã dùng cho lệnh khác.")
		}
		return viewLock(old), nil, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	if body.Action != "UNLOCK" {
		if err := s.checkApproval(r, id); err != nil {
			return nil, nil, err
		}
	}
	cmd, err := s.commands.Issue(r.Context(), r.q, command.Request{
		DeviceID: id, Action: body.Action, Reason: why, IncidentID: body.IncidentID, RequestedBy: r.who.UserID, IdempotencyKey: key,
		Message: "Máy tính đã bị khóa bởi bộ phận An ninh thông tin.",
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, command.ErrDeviceNotActive), errors.Is(err, command.ErrNothingToUnlock):
		return nil, nil, conflict("Không gửi được lệnh: " + err.Error() + ".")
	case errors.As(err, &pgErr) && pgErr.ConstraintName == "lock_commands_incident_id_fkey":
		return nil, nil, invalid("Sự cố không tồn tại.")
	case errors.As(err, &pgErr) && pgErr.ConstraintName == "lock_commands_idempotency_key_key":
		return nil, nil, conflict("Lệnh này đang được xử lý, hãy tải lại.")
	case err != nil:
		return nil, nil, err
	}
	r.after = func() {
		s.commands.Notify(id)
		s.CommandChanged(id, cmd.ID)
	}
	return viewLock(cmd), &Action{Name: "device." + strings.ToLower(body.Action), TargetType: "device", TargetID: id.String(), Reason: why}, nil
}

func (s *Server) getLock(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	c, err := r.q.GetLockCommand(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNotFound
	}
	return viewLock(c), nil, err
}

func (s *Server) cancelLock(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.CancelCommand(r.Context(), id)
	r.after = func() { s.CommandChanged(uuid.Nil, id) }
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, conflict("Chỉ hủy được lệnh máy chưa nhận.")
	}
	return nil, &Action{Name: "lock_command.cancel", TargetType: "lock_command", TargetID: id.String()}, nil
}

func (s *Server) createEmployee(r *request) (any, *Action, error) {
	var body struct {
		EmployeeCode string  `json:"employee_code"`
		DisplayName  string  `json:"display_name"`
		Email        *string `json:"email"`
		Department   *string `json:"department"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(body.EmployeeCode) == "" || strings.TrimSpace(body.DisplayName) == "" {
		return nil, nil, invalid("Cần mã nhân viên và tên hiển thị.")
	}
	id := uuid.Must(uuid.NewV7())
	err := r.q.CreateUser(r.Context(), db.CreateUserParams{
		ID: id, Kind: "employee", EmployeeCode: &body.EmployeeCode, DisplayName: body.DisplayName, Email: body.Email, Department: body.Department,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.ConstraintName == "users_employee_code_key" || pgErr.ConstraintName == "users_employee_code_lower_idx") {
		return nil, nil, conflict("Mã nhân viên đã tồn tại.")
	}
	return map[string]any{"id": id}, &Action{Name: "employee.create", TargetType: "user", TargetID: id.String()}, err
}

func (s *Server) ackNotice(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.AckNotice(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, conflict("Nhân viên không tồn tại hoặc đã xác nhận trước đó.")
	}
	return nil, &Action{Name: "employee.notice_ack", TargetType: "user", TargetID: id.String()}, nil
}

func (s *Server) createToken(r *request) (any, *Action, error) {
	body := struct {
		MaxUses        int32      `json:"max_uses"`
		ExpectedSerial *string    `json:"expected_serial"`
		OwnerUserID    *uuid.UUID `json:"owner_user_id"`
		Department     *string    `json:"department"`
		ValidDays      int        `json:"valid_days"`
	}{MaxUses: 1, ValidDays: 1}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	if body.MaxUses < 1 || body.MaxUses > maxTokenUses {
		return nil, nil, invalid("max_uses phải từ 1 tới 1000.")
	}
	if body.MaxUses > 1 && (body.OwnerUserID != nil || body.ExpectedSerial != nil) {
		return nil, nil, invalid("Token dùng nhiều lần không gắn được với một nhân viên hoặc một serial.")
	}
	if body.ValidDays < 1 || body.ValidDays > maxTokenDays || body.ValidDays > 1 && body.MaxUses == 1 {
		return nil, nil, invalid("Mã nhiều máy dùng được 1 tới 90 ngày, mã một máy chỉ dùng trong 1 ngày.")
	}
	if body.Department != nil {
		d, err := department(*body.Department)
		if err != nil {
			return nil, nil, err
		}
		body.Department = &d
	}
	token, id, expires := randomToken(), uuid.Must(uuid.NewV7()), time.Now().AddDate(0, 0, body.ValidDays)
	err := r.q.CreateEnrollmentToken(r.Context(), db.CreateEnrollmentTokenParams{
		ID: id, TokenSha256: hashToken(token), MaxUses: body.MaxUses, ExpectedSerial: body.ExpectedSerial, OwnerUserID: body.OwnerUserID,
		RequireApproval: body.MaxUses > 1, ExpiresAt: expires, CreatedBy: r.who.UserID, Department: body.Department,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "enrollment_tokens_owner_user_id_fkey" {
		return nil, nil, invalid("Nhân viên không tồn tại.")
	}
	return map[string]any{"id": id, "token": token, "expires_at": expires, "command": s.installCommand(token), "script": s.installScript(token)},
		&Action{Name: "enrollment_token.create", TargetType: "enrollment_token", TargetID: id.String()}, err
}

func (s *Server) listAdminActions(r *request) (any, *Action, error) {
	before := int64(math.MaxInt64)
	if c := r.URL.Query().Get("cursor"); c != "" {
		var err error
		if before, err = strconv.ParseInt(c, 10, 64); err != nil {
			return nil, nil, invalid("Cursor không hợp lệ.")
		}
	}
	rows, err := r.q.ListAdminActions(r.Context(), db.ListAdminActionsParams{BeforeID: before, MaxRows: pageSize})
	if err != nil {
		return nil, nil, err
	}
	items, next := make([]json.RawMessage, len(rows)), ""
	for i, a := range rows {
		items[i] = a.PayloadRaw
	}
	if len(rows) == pageSize {
		next = strconv.FormatInt(rows[len(rows)-1].ID, 10)
	}
	return map[string]any{"items": items, "next_cursor": next},
		&Action{Name: "admin_actions.view", TargetType: "admin_actions", TargetID: "*"}, nil
}
