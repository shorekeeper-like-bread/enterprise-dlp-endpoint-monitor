package db

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AuditFilter là điều kiện tìm log. Viết tay thay vì sqlc: bộ lọc tùy chọn mà gộp vào một câu SQL cố định
// thì PostgreSQL chọn kế hoạch chung, bỏ lỡ index.
type AuditFilter struct {
	Stream      string
	From, To    time.Time
	DeviceID    *uuid.UUID
	UserID      *uuid.UUID
	UserDevices []uuid.UUID // máy đang giao cho UserID; agent không biết mã nhân viên nên log thường chỉ có máy
	IncidentID  *uuid.UUID
	MinSeverity int16
	Categories  []string
	Text        string
	Group       string // nhóm thay đổi hệ thống
	Before      *AuditCursor
	Limit       int
}

type AuditCursor struct {
	ReceivedAt time.Time
	DeviceID   uuid.UUID
	Seq        int64
}

type AuditRow struct {
	AuditLog
	Hostname  string  `db:"hostname"`
	OwnerName *string `db:"owner_name"`
}

func (q *Queries) SearchAudit(ctx context.Context, f AuditFilter) ([]AuditRow, error) {
	sql, args := f.SQL()
	rows, err := q.db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[AuditRow])
}

// SQL công khai để đo EXPLAIN đúng câu mà dashboard chạy.
func (f AuditFilter) SQL() (string, []any) {
	var where []string
	args := []any{pgx.QueryExecModeDescribeExec}
	add := func(format string, values ...any) {
		marks := make([]any, len(values))
		for i, v := range values {
			args = append(args, v)
			marks[i] = fmt.Sprintf("$%d", len(args)-1)
		}
		where = append(where, fmt.Sprintf(format, marks...))
	}
	add("stream = %s", f.Stream)
	add("received_at >= %s", f.From)
	add("received_at < %s", f.To)
	if f.DeviceID != nil {
		add("device_id = %s", *f.DeviceID)
	}
	if f.UserID != nil {
		add("(user_id = %s OR device_id = ANY (%s))", *f.UserID, f.UserDevices)
	}
	if f.IncidentID != nil {
		add("incident_id = %s", *f.IncidentID)
	}
	if f.MinSeverity > 0 {
		add("severity >= %s", f.MinSeverity)
		if f.MinSeverity >= 2 {
			where = append(where, "severity >= 2") // khớp điều kiện của index một phần
		}
	}
	if len(f.Categories) > 0 {
		add("category = ANY (%s)", f.Categories)
	}
	if f.Group != "" {
		add("details ->> 'group' = %s", f.Group)
	}
	if f.Text != "" {
		add("search_text ILIKE %s", "%"+likeEscaper.Replace(f.Text)+"%")
	}
	if f.Before != nil {
		add("(received_at, device_id, seq) < (%s, %s, %s)", f.Before.ReceivedAt, f.Before.DeviceID, f.Before.Seq)
	}
	return fmt.Sprintf(`SELECT a.*, d.hostname, u.display_name AS owner_name FROM (
  SELECT * FROM audit_logs WHERE %s ORDER BY received_at DESC, device_id DESC, seq DESC LIMIT %d
) a JOIN devices d ON d.id = a.device_id LEFT JOIN users u ON u.id = COALESCE(a.user_id, d.owner_user_id)
ORDER BY a.received_at DESC, a.device_id DESC, a.seq DESC`, strings.Join(where, " AND "), f.Limit), args
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
