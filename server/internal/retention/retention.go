// Package retention xóa phân vùng log hết hạn lưu. Chạy bằng tài khoản chủ sở hữu database, không chạy trong server.
package retention

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/adminlog"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/worm"
)

const (
	MinSecurity = 30 * 24 * time.Hour
	MinWeb      = 7 * 24 * time.Hour
)

type Partition struct {
	Name   string    `json:"partition"`
	Stream string    `json:"stream"`
	Until  time.Time `json:"until"`
	Held   int       `json:"held_events"` // event của sự cố đang mở, đã chép sang kho WORM trước khi xóa
}

// Expired liệt kê phân vùng mà event mới nhất có thể có cũng đã quá hạn.
func Expired(ctx context.Context, pool *pgxpool.Pool, security, web time.Duration, now time.Time) ([]Partition, error) {
	if security < MinSecurity || web < MinWeb {
		return nil, errors.New("thời hạn lưu quá ngắn: SECURITY ít nhất 30 ngày, WEB ít nhất 7 ngày")
	}
	rows, err := pool.Query(ctx, `SELECT c.relname, p.relname, (regexp_match(pg_get_expr(c.relpartbound, c.oid), 'TO \(''([^'']+)''\)'))[1]::timestamptz
		FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname IN ('audit_logs_security', 'audit_logs_web') ORDER BY 3, 1`)
	if err != nil {
		return nil, err
	}
	var out []Partition
	for rows.Next() {
		var p Partition
		var parent string
		if err := rows.Scan(&p.Name, &parent, &p.Until); err != nil {
			return nil, err
		}
		keep := security
		p.Stream = "SECURITY"
		if parent == "audit_logs_web" {
			keep, p.Stream = web, "WEB"
		}
		if p.Until.Before(now.Add(-keep)) {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// Purge xóa một phân vùng. Dòng nhật ký quản trị nằm cùng transaction: không ghi được thì không xóa.
func Purge(ctx context.Context, pool *pgxpool.Pool, w worm.Store, p *Partition, actor uuid.UUID) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Khóa bảng cha chặn cả ghi log; thà bỏ lượt này còn hơn bắt mọi máy trạm chờ.
		if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '5s'"); err != nil {
			return err
		}
		table := pgx.Identifier{p.Name}.Sanitize()
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (a.device_id, a.seq) a.stream, a.device_id, a.seq, a.received_at, a.batch_id, a.payload_raw, a.prev_hash, a.event_hash, i.id
			FROM `+table+` a JOIN incidents i ON i.status IN ('open', 'investigating') AND i.device_id = a.device_id
				AND (a.incident_id = i.id OR a.received_at BETWEEN i.opened_at - interval '30 minutes' AND i.opened_at + interval '30 minutes')
			ORDER BY a.device_id, a.seq`)
		if err != nil {
			return err
		}
		var held bytes.Buffer
		enc := json.NewEncoder(&held)
		for rows.Next() {
			var e struct {
				Stream     string    `json:"stream"`
				DeviceID   uuid.UUID `json:"device_id"`
				Seq        int64     `json:"seq"`
				ReceivedAt time.Time `json:"received_at"`
				BatchID    uuid.UUID `json:"batch_id"`
				Payload    []byte    `json:"payload_base64"`
				PrevHash   []byte    `json:"prev_hash_base64"`
				EventHash  []byte    `json:"event_hash_base64"`
				IncidentID uuid.UUID `json:"incident_id"`
			}
			if err := rows.Scan(&e.Stream, &e.DeviceID, &e.Seq, &e.ReceivedAt, &e.BatchID, &e.Payload, &e.PrevHash, &e.EventHash, &e.IncidentID); err != nil {
				return err
			}
			p.Held++
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		reason := fmt.Sprintf("Hết hạn lưu, log tới %s", p.Until.UTC().Format("02/01/2006"))
		if p.Held > 0 {
			if w == nil {
				return fmt.Errorf("%s có %d event thuộc sự cố đang mở; cấu hình kho WORM (DLP_WORM_URL) hoặc đóng sự cố trước", p.Name, p.Held)
			}
			uri, err := w.Put(ctx, fmt.Sprintf("holds/%s-%s.jsonl", p.Name, time.Now().UTC().Format("20060102T150405.000Z")), held.Bytes())
			if err != nil {
				return err
			}
			reason += fmt.Sprintf("; giữ %d event của sự cố đang mở tại %s", p.Held, uri)
		}
		if err := adminlog.Record(ctx, db.New(tx), adminlog.Action{
			ActorID: actor, Name: "audit.purge", TargetType: "partition", TargetID: p.Name, Reason: reason, SourceIP: netip.IPv6Loopback(),
		}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DROP TABLE "+table)
		return err
	})
}
