// Package adminlog ghi nhật ký thao tác quản trị thành một chuỗi hash.
package adminlog

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/store/db"
)

type Action struct {
	ActorID    uuid.UUID
	Name       string
	TargetType string
	TargetID   string
	Reason     string
	SourceIP   netip.Addr
}

// Record nối một dòng vào chuỗi hash admin_actions. Gọi trong cùng transaction với thao tác: không ghi
// được nhật ký thì thao tác cũng không thành.
func Record(ctx context.Context, q *db.Queries, a Action) error {
	if err := q.LockAdminChain(ctx); err != nil {
		return err
	}
	last, err := q.LastAdminAction(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		last.RowHash = chain.AdminGenesis()
	} else if err != nil {
		return err
	}
	row := db.InsertAdminActionParams{
		ID: last.ID + 1, OccurredAt: time.Now().UTC().Truncate(time.Millisecond), ActorID: a.ActorID, Action: a.Name,
		TargetType: a.TargetType, TargetID: a.TargetID, SourceIp: a.SourceIP.Unmap(), PrevHash: last.RowHash,
	}
	if a.Reason != "" {
		row.Reason = &a.Reason
	}
	if row.PayloadRaw, err = payloadOf(row.ID, row.OccurredAt, row.ActorID, row.Action, row.TargetType, row.TargetID, row.Reason, row.SourceIp); err != nil {
		return err
	}
	row.RowHash = chain.AdminHash(row.PrevHash, row.PayloadRaw)
	return q.InsertAdminAction(ctx, row)
}

// Matches cho biết các cột tra cứu còn khớp payload_raw đã hash hay không.
func Matches(a db.AdminAction) bool {
	p, err := payloadOf(a.ID, a.OccurredAt, a.ActorID, a.Action, a.TargetType, a.TargetID, a.Reason, a.SourceIp)
	return err == nil && bytes.Equal(p, a.PayloadRaw)
}

func payloadOf(id int64, at time.Time, actor uuid.UUID, action, targetType, targetID string, reason *string, ip netip.Addr) ([]byte, error) {
	return chain.Canonical(map[string]any{
		"schema": "dlp.admin_action.v1", "id": id, "occurred_at": chain.Time(at), "actor_id": actor, "action": action,
		"target_type": targetType, "target_id": targetID, "reason": reason, "source_ip": ip.String(),
	})
}
