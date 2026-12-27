package admin

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"congty.vn/dlp/server/internal/store/db"
)

// --- Ai được xem, trên máy nào, phòng ban nào ---

const maxDepartments = 100

// visible trả các phòng ban người này được xem, nil nếu thấy tất cả.
func (w session) visible() []string {
	if !w.scoped() {
		return nil
	}
	return w.Departments
}

// label gọn một dòng chữ người dùng nhập.
func label(s, what string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	if n := utf8.RuneCountInString(s); n < 1 || n > 100 || strings.ContainsFunc(s, unicode.IsControl) {
		return "", invalid(what + " phải dài từ 1 tới 100 ký tự.")
	}
	return s, nil
}

func department(s string) (string, error) { return label(s, "Tên phòng ban") }

func departments(in []string) ([]string, error) {
	if len(in) == 0 || len(in) > maxDepartments {
		return nil, invalid("Chọn ít nhất một phòng ban.")
	}
	out := make([]string, 0, len(in))
	for _, d := range in {
		d, err := department(d)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func grantable(role string) error {
	if role != viewer && role != analyst && role != responder {
		return invalid("Chỉ cấp được quyền viewer, analyst hoặc responder.")
	}
	return nil
}

func (s *Server) listAccess(r *request) (any, *Action, error) {
	names, err := r.q.ListDepartments(r.Context())
	if err != nil {
		return nil, nil, err
	}
	accounts, err := r.q.ListAccounts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	machines, err := r.q.ListConsoleMachines(r.Context())
	if err != nil {
		return nil, nil, err
	}
	of := map[uuid.UUID][]map[string]any{}
	for _, m := range machines {
		of[m.UserID] = append(of[m.UserID], map[string]any{
			"id": m.ID, "name": m.Name, "code_expires_at": m.CodeExpiresAt, "activated_at": m.ActivatedAt, "last_used_at": m.LastUsedAt, "current": m.ID == r.who.Machine,
		})
	}
	return map[string]any{
		"departments": append([]string{}, names...),
		"accounts": jsonList(accounts, func(a db.ListAccountsRow) map[string]any {
			return map[string]any{
				"id": a.ID, "display_name": a.DisplayName, "email": a.Email, "role": a.AdminRole, "status": a.Status, "departments": a.ScopeDepartments,
				"machines": append([]map[string]any{}, of[a.ID]...),
			}
		}),
	}, nil, nil
}

func (s *Server) addAccount(r *request) (any, *Action, error) {
	var body struct {
		DisplayName string   `json:"display_name"`
		Email       string   `json:"email"`
		Role        string   `json:"role"`
		Departments []string `json:"departments"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	name, err := label(body.DisplayName, "Tên")
	if err != nil {
		return nil, nil, err
	}
	email := strings.TrimSpace(body.Email)
	if a, err := mail.ParseAddress(email); err != nil || a.Address != email || len(email) > 254 {
		return nil, nil, invalid("Email không hợp lệ.")
	}
	if err := grantable(body.Role); err != nil {
		return nil, nil, err
	}
	scope, err := departments(body.Departments)
	if err != nil {
		return nil, nil, err
	}
	id := uuid.Must(uuid.NewV7())
	err = r.q.CreateUser(r.Context(), db.CreateUserParams{ID: id, Kind: "admin", DisplayName: name, Email: &email, AdminRole: &body.Role, ScopeDepartments: scope})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "users_admin_email_idx" {
		return nil, nil, conflict("Email này đã có trong danh sách.")
	}
	return map[string]any{"id": id}, &Action{Name: "access.account_add", TargetType: "user", TargetID: id.String(), Reason: body.Role + ": " + strings.Join(scope, ", ")}, err
}

func (s *Server) patchAccount(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		DisplayName *string  `json:"display_name"`
		Role        *string  `json:"role"`
		Status      *string  `json:"status"`
		Departments []string `json:"departments"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	var what []string
	if body.DisplayName != nil {
		name, err := label(*body.DisplayName, "Tên")
		if err != nil {
			return nil, nil, err
		}
		body.DisplayName = &name
		what = append(what, "tên: "+name)
	}
	if body.Role != nil {
		if err := grantable(*body.Role); err != nil {
			return nil, nil, err
		}
		what = append(what, "vai trò: "+*body.Role)
	}
	if body.Status != nil {
		if *body.Status != "active" && *body.Status != "disabled" {
			return nil, nil, invalid("Trạng thái phải là active hoặc disabled.")
		}
		what = append(what, "trạng thái: "+*body.Status)
	}
	if body.Departments != nil {
		if body.Departments, err = departments(body.Departments); err != nil {
			return nil, nil, err
		}
		what = append(what, "phòng ban: "+strings.Join(body.Departments, ", "))
	}
	if len(what) == 0 {
		return nil, nil, invalid("Không có gì để sửa.")
	}
	n, err := r.q.UpdateAccount(r.Context(), db.UpdateAccountParams{
		ID: id, DisplayName: body.DisplayName, AdminRole: body.Role, Status: body.Status, ScopeDepartments: body.Departments,
	})
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	return nil, &Action{Name: "access.account_update", TargetType: "user", TargetID: id.String(), Reason: strings.Join(what, "; ")}, nil
}

func (s *Server) addMachine(r *request) (any, *Action, error) {
	user, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	name, err := label(body.Name, "Tên máy")
	if err != nil {
		return nil, nil, err
	}
	accounts, err := r.q.ListAccounts(r.Context())
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(accounts, func(a db.ListAccountsRow) bool { return a.ID == user })
	if i < 0 {
		return nil, nil, errNotFound
	}
	if accounts[i].Status != "active" {
		return nil, nil, conflict("Tài khoản này đang bị khóa.")
	}
	id, code, expires, err := NewMachine(r.Context(), r.q, user, name)
	return map[string]any{"id": id, "code": code, "expires_at": expires},
		&Action{Name: "access.machine_add", TargetType: "console_machine", TargetID: id.String(), Reason: name}, err
}

func (s *Server) revokeMachine(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	if id == r.who.Machine {
		return nil, nil, conflict("Đây là máy bạn đang dùng. Hãy thu hồi từ một máy khác.")
	}
	n, err := r.q.RevokeConsoleMachine(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	return nil, &Action{Name: "access.machine_revoke", TargetType: "console_machine", TargetID: id.String()}, nil
}

// --- Máy nhân viên: mã cài và xác nhận ---

func (s *Server) listInstallCodes(r *request) (any, *Action, error) {
	rows, err := r.q.ListInstallCodes(r.Context())
	return map[string]any{"items": jsonList(rows, func(c db.ListInstallCodesRow) map[string]any {
		return map[string]any{"id": c.ID, "department": c.Department, "max_uses": c.MaxUses, "used_count": c.UsedCount, "expires_at": c.ExpiresAt, "created_at": c.CreatedAt}
	})}, nil, err
}

func (s *Server) revokeInstallCode(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.RevokeEnrollmentToken(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	return nil, &Action{Name: "enrollment_token.revoke", TargetType: "enrollment_token", TargetID: id.String()}, nil
}

// assignDevice ghi máy này của ai, phòng nào. Nhân viên được nhận ra bằng tài khoản (thường là tài khoản Windows
// agent đọc được): đã có thì sửa tên và phòng ban, chưa có thì tạo. Máy đang chờ thì bắt đầu được giám sát từ đây.
func (s *Server) assignDevice(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Account     string `json:"account"`
		DisplayName string `json:"display_name"`
		Department  string `json:"department"`
		NoticeAcked bool   `json:"notice_acked"`
		Rename      bool   `json:"rename"` // đặt tên máy theo tên nhân viên
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	account, err1 := label(body.Account, "Tài khoản nhân viên")
	name, err2 := label(body.DisplayName, "Tên nhân viên")
	dept, err3 := department(body.Department)
	for _, err := range []error{err1, err2, err3} {
		if err != nil {
			return nil, nil, err
		}
	}
	user, acked, err := s.employee(r.Context(), r.q, account, name, dept)
	if err != nil {
		return nil, nil, err
	}
	if !acked {
		if !body.NoticeAcked {
			return nil, nil, conflict("Cần xác nhận nhân viên này đã nhận thông báo giám sát.")
		}
		if _, err := r.q.AckNotice(r.Context(), user); err != nil {
			return nil, nil, err
		}
	}
	old, err := s.replaceOld(r, id)
	if err != nil {
		return nil, nil, err
	}
	n, err := r.q.AssignDevice(r.Context(), db.AssignDeviceParams{ID: id, OwnerUserID: user, Department: dept})
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, conflict("Máy không tồn tại, đã thu hồi hoặc đã cho nghỉ.")
	}
	why := account + ", " + dept + old
	if !acked {
		why += "; xác nhận đã nhận thông báo giám sát"
	}
	if body.Rename {
		if _, err := r.q.RenameDevice(r.Context(), db.RenameDeviceParams{ID: id, Label: name}); err != nil {
			return nil, nil, err
		}
		why += "; đặt tên máy: " + name
	}
	if old == "" {
		r.after = func() { s.hub.DeviceChanged(id) }
	}
	return map[string]any{"owner_user_id": user}, &Action{Name: "device.assign", TargetType: "device", TargetID: id.String(), Reason: why},
		r.q.MoveUserDevices(r.Context(), db.MoveUserDevicesParams{OwnerUserID: &user, Department: &dept})
}

// renameDevice đặt tên hiển thị cho máy; để trống thì về lại tên trong Windows. Nhật ký vẫn ghi theo tên Windows.
func (s *Server) renameDevice(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Label string `json:"label"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	name, why := "", "Bỏ tên đã đặt"
	if strings.TrimSpace(body.Label) != "" {
		if name, err = label(body.Label, "Tên máy"); err != nil {
			return nil, nil, err
		}
		why = "Tên mới: " + name
	}
	n, err := r.q.RenameDevice(r.Context(), db.RenameDeviceParams{ID: id, Label: name})
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errNotFound
	}
	r.after = func() { s.hub.DeviceChanged(id) }
	return nil, &Action{Name: "device.rename", TargetType: "device", TargetID: id.String(), Reason: why}, nil
}

func (s *Server) employee(ctx context.Context, q *db.Queries, account, name, dept string) (id uuid.UUID, acked bool, err error) {
	e, err := q.FindEmployeeByCode(ctx, account)
	if errors.Is(err, pgx.ErrNoRows) {
		id = uuid.Must(uuid.NewV7())
		return id, false, q.CreateUser(ctx, db.CreateUserParams{ID: id, Kind: "employee", EmployeeCode: &account, DisplayName: name, Department: &dept})
	}
	if err != nil {
		return id, false, err
	}
	return e.ID, e.NoticeAckAt != nil, q.UpdateEmployee(ctx, db.UpdateEmployeeParams{ID: e.ID, DisplayName: name, Department: &dept})
}
