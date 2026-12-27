// Package ingest nhận batch log: kiểm chữ ký, khử trùng, nối chuỗi hash rồi mới xác nhận.
package ingest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/types/known/durationpb"

	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/event"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	MaxEvents       = 500
	maxPayload      = 64 << 10
	queueTimeout    = 2 * time.Second
	brokenRule      = "R-OPS-02"
	brokenRiskScore = 85
)

type Service struct {
	dlpv1.UnimplementedAuditServer
	pool  *pgxpool.Pool
	slots chan struct{}
	// stored chạy sau COMMIT với các event vừa ghi.
	stored func(device uuid.UUID, stream string, rows []db.InsertAuditLogsParams)
}

func New(pool *pgxpool.Pool, stored func(uuid.UUID, string, []db.InsertAuditLogsParams)) *Service {
	// Chừa kết nối DB cho lệnh khóa và dashboard khi cả fleet cùng xả log.
	return &Service{pool: pool, slots: make(chan struct{}, max(1, pool.Config().MaxConns*3/4)), stored: stored}
}

func (s *Service) UploadBatch(ctx context.Context, b *dlpv1.AuditBatch) (*dlpv1.AuditBatchAck, error) {
	id := agentauth.From(ctx)
	stream, batchID, err := validate(b, id)
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(queueTimeout)
	defer timer.Stop()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-timer.C:
		return nil, withDetail(codes.ResourceExhausted, "máy chủ đang quá tải", &errdetails.RetryInfo{RetryDelay: durationpb.New(2 * time.Second)})
	case <-ctx.Done():
		return nil, status.FromContextError(ctx.Err()).Err()
	}

	digest := sha256.Sum256(chain.BatchMessage(id.DeviceID.String(), stream, b.FirstSeq, b.LastSeq, b.HeadHash))
	if !ecdsa.VerifyASN1(id.Key, digest[:], b.Signature) {
		s.incident(ctx, id.DeviceID, "Chữ ký batch log không hợp lệ")
		return nil, status.Error(codes.InvalidArgument, "chữ ký batch không hợp lệ")
	}

	var acked uint64
	var rows []db.InsertAuditLogsParams
	err = store.Tx(ctx, s.pool, func(q *db.Queries) error {
		acked, rows, err = appendBatch(ctx, q, id, stream, batchID, b)
		return err
	})
	switch status.Code(err) {
	case codes.OK:
		if len(rows) > 0 {
			s.stored(id.DeviceID, stream, rows)
		}
		return &dlpv1.AuditBatchAck{AckedThroughSeq: acked}, nil
	case codes.Aborted:
		s.incident(ctx, id.DeviceID, "Chuỗi log "+stream+" rẽ nhánh: agent gửi nội dung khác cho seq đã nhận")
		return nil, err
	case codes.OutOfRange:
		return nil, err
	}
	return nil, agentauth.Internal("ghi batch log", err)
}

func validate(b *dlpv1.AuditBatch, id agentauth.Identity) (string, uuid.UUID, error) {
	bad := func(msg string) (string, uuid.UUID, error) {
		return "", uuid.Nil, status.Error(codes.InvalidArgument, msg)
	}
	if b.DeviceId != id.DeviceID.String() {
		return "", uuid.Nil, status.Error(codes.PermissionDenied, "device_id không khớp chứng chỉ")
	}
	stream := map[dlpv1.AuditStream]string{
		dlpv1.AuditStream_AUDIT_STREAM_SECURITY: chain.StreamSecurity, dlpv1.AuditStream_AUDIT_STREAM_WEB: chain.StreamWeb,
	}[b.Stream]
	batchID, err := uuid.Parse(b.BatchId)
	n := uint64(len(b.Events))
	switch {
	case stream == "" || err != nil:
		return bad("stream hoặc batch_id không hợp lệ")
	case n == 0 || n > MaxEvents:
		return bad("batch phải có từ 1 tới 500 event")
	case b.FirstSeq == 0 || b.LastSeq != b.FirstSeq+n-1 || b.LastSeq > 1<<53:
		return bad("khoảng seq không khớp số event")
	case len(b.HeadHash) != 32 || len(b.PrevHash) != 32:
		return bad("hash phải dài 32 byte")
	}
	for i, e := range b.Events {
		if e.Seq != b.FirstSeq+uint64(i) || len(e.EventHash) != 32 || len(e.Payload) > maxPayload ||
			e.Tombstone != (len(e.PayloadSha256) == 32) || e.Tombstone != (len(e.Payload) == 0) {
			return bad("event không hợp lệ")
		}
	}
	if !bytes.Equal(b.Events[n-1].EventHash, b.HeadHash) {
		return bad("head_hash không khớp event cuối")
	}
	return stream, batchID, nil
}

// appendBatch trả seq cuối đã nằm trong DB. Hàng audit_chain_heads bị khóa tới hết transaction nên hai lần
// gửi lại cùng lúc không thể ghi trùng.
func appendBatch(ctx context.Context, q *db.Queries, id agentauth.Identity, stream string, batchID uuid.UUID, b *dlpv1.AuditBatch) (uint64, []db.InsertAuditLogsParams, error) {
	device := id.DeviceID
	head, err := q.LockChainHead(ctx, db.LockChainHeadParams{DeviceID: device, Stream: stream})
	if err != nil {
		return 0, nil, err
	}
	last := uint64(head.LastSeq)
	state := &dlpv1.ChainState{ExpectedSeq: last + 1, HeadHash: head.HeadHash}
	if b.FirstSeq > last+1 {
		skipped, err := acceptGap(ctx, q, device, stream, last+1, b.FirstSeq-1)
		if err != nil {
			return 0, nil, err
		}
		if !skipped {
			return 0, nil, withDetail(codes.OutOfRange, "thiếu event trước batch này", state)
		}
		last, head.HeadHash = b.FirstSeq-1, b.PrevHash
	}
	// Phần đã nhận rồi phải giống hệt; khác là agent đã viết lại lịch sử (vd. khôi phục snapshot máy).
	if b.FirstSeq <= last {
		at := min(last, b.LastSeq)
		known := head.HeadHash
		if at != last {
			if known, err = q.GetEventHash(ctx, db.GetEventHashParams{Stream: stream, DeviceID: device, Seq: int64(at)}); err != nil {
				return 0, nil, err
			}
		}
		if !bytes.Equal(known, b.Events[at-b.FirstSeq].EventHash) {
			return 0, nil, withDetail(codes.Aborted, "chuỗi log rẽ nhánh", state)
		}
	}
	if b.LastSeq <= last {
		return last, nil, nil
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	prev, broken := head.HeadHash, false
	if b.FirstSeq == last+1 && !bytes.Equal(b.PrevHash, prev) {
		broken = true
	}
	fresh := b.Events[last+1-b.FirstSeq:]
	rows := make([]db.InsertAuditLogsParams, len(fresh))
	for i, e := range fresh {
		payloadHash := e.PayloadSha256
		var c event.Columns
		if e.Tombstone {
			c = event.Tombstone(payloadHash, stream, now)
		} else {
			payloadHash = chain.PayloadHash(e.Payload)
			var bound bool
			c, bound = event.Parse(e.Payload, device, stream, e.Seq, now)
			broken = broken || !bound
		}
		if !bytes.Equal(chain.EventHash(prev, payloadHash), e.EventHash) {
			broken = true
		}
		rows[i] = db.InsertAuditLogsParams{
			Stream: stream, ReceivedAt: now, DeviceID: device, Seq: int64(e.Seq), EventID: c.EventID, BatchID: batchID,
			UserID: c.UserID, OccurredAt: c.OccurredAt, EventType: c.EventType, Category: c.Category, Severity: c.Severity,
			RiskScore: c.RiskScore, RuleIds: c.RuleIDs, IncidentID: c.IncidentID, SearchText: c.SearchText, Details: c.Details,
			PayloadRaw: append([]byte{}, e.Payload...), PrevHash: prev, EventHash: e.EventHash,
		}
		// Nối tiếp từ hash agent gửi để các event sau vẫn kiểm được dù một event hỏng.
		prev = e.EventHash
	}
	if _, err := q.InsertAuditLogs(ctx, rows); err != nil {
		return 0, nil, err
	}
	if err := q.InsertAuditBatch(ctx, db.InsertAuditBatchParams{
		ID: batchID, DeviceID: device, Stream: stream, FirstSeq: int64(b.FirstSeq), LastSeq: int64(b.LastSeq),
		HeadHash: b.HeadHash, Signature: b.Signature, KeyID: chain.DeviceKeyID(id.Cert.RawSubjectPublicKeyInfo), ReceivedAt: now,
	}); err != nil {
		return 0, nil, err
	}
	for _, r := range rows {
		if r.IncidentID == nil {
			continue
		}
		if err := q.RecordIncidentEvent(ctx, db.RecordIncidentEventParams{
			ID: *r.IncidentID, DeviceID: device, Score: r.RiskScore, RuleIds: r.RuleIds, EventType: r.EventType,
		}); err != nil {
			return 0, nil, err
		}
	}
	for _, r := range rows {
		switch r.EventType {
		case AutoLocked:
			if err := recordLocalLock(ctx, q, device, r); err != nil {
				return 0, nil, err
			}
		case uninstalled:
			// Cho phép gỡ chỉ dùng một lần: cài lại thì chủ phải bật lại mới gỡ được tiếp.
			if _, err := q.SetRemovable(ctx, db.SetRemovableParams{ID: device}); err != nil {
				return 0, nil, err
			}
		}
	}
	if broken {
		if err := q.MarkChainBroken(ctx, db.MarkChainBrokenParams{DeviceID: device, Stream: stream}); err != nil {
			return 0, nil, err
		}
		if err := openIncident(ctx, q, device, "Chuỗi hash log "+stream+" bị hỏng"); err != nil {
			return 0, nil, err
		}
	}
	return b.LastSeq, rows, q.AdvanceChainHead(ctx, db.AdvanceChainHeadParams{
		DeviceID: device, Stream: stream, LastSeq: int64(b.LastSeq), HeadHash: b.HeadHash,
	})
}

// acceptGap cho chuỗi nối tiếp sau đoạn DB bị thiếu, chỉ khi người vận hành đã khai báo khôi phục từ bản sao lưu.
// Máy trạm đã xóa các event được ACK, nên không có đường này thì mọi máy kẹt vĩnh viễn sau khi khôi phục.
// Mỗi chuỗi được một lần cho mỗi lần khôi phục; đoạn thiếu được ghi lại và luôn hiện trong verify-chain.
func acceptGap(ctx context.Context, q *db.Queries, device uuid.UUID, stream string, from, to uint64) (bool, error) {
	r, err := q.OpenRestore(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	n, err := q.InsertGap(ctx, db.InsertGapParams{DeviceID: device, Stream: stream, FromSeq: int64(from), ToSeq: int64(to), RestoreID: r.ID})
	if n > 0 {
		slog.Warn("chấp nhận đoạn log mất do khôi phục DB", "device", device, "stream", stream, "from", from, "to", to)
	}
	return n > 0, err
}

// AutoLocked là loại event agent gửi khi tự khóa theo luật.
const AutoLocked = "lock.auto_locked"

// uninstalled: agent gửi ngay trước khi bị gỡ đúng cách.
const uninstalled = "agent.uninstalled"

// recordLocalLock đưa lần tự khóa vào lịch sử khóa, cũng là số liệu cho cầu dao toàn fleet.
func recordLocalLock(ctx context.Context, q *db.Queries, device uuid.UUID, r db.InsertAuditLogsParams) error {
	var d struct {
		State      string          `json:"state"`
		LockID     uuid.UUID       `json:"lock_id"`
		IncidentID *uuid.UUID      `json:"incident_id"`
		Steps      json.RawMessage `json:"steps"`
		Rules      []struct {
			RuleID  string `json:"rule_id"`
			Version int32  `json:"version"`
		} `json:"rules"`
	}
	action := map[string]string{"SOFT_LOCKED": "SOFT_LOCK", "HARD_ISOLATED": "HARD_ISOLATE"}
	if err := json.Unmarshal(r.Details, &d); err != nil || action[d.State] == "" || d.LockID == uuid.Nil || len(d.Rules) == 0 {
		return nil // event vẫn nằm trong log; nội dung lạ không được làm kẹt cả chuỗi
	}
	seq, err := q.AllocateCommandSeq(ctx, device)
	if err != nil {
		return err
	}
	names := make([]string, len(d.Rules))
	for i, rule := range d.Rules {
		names[i] = rule.RuleID
	}
	ack, err := json.Marshal(map[string]any{"rules": d.Rules, "steps": d.Steps})
	if err != nil {
		return err
	}
	return q.InsertLocalLock(ctx, db.InsertLocalLockParams{
		ID: uuid.Must(uuid.NewV7()), DeviceID: device, CommandSeq: seq.CommandSeq, Action: action[d.State], LockID: d.LockID,
		IncidentID: d.IncidentID, Reason: "Agent tự khóa theo luật " + strings.Join(names, ", "), Ack: ack,
	})
}

func openIncident(ctx context.Context, q *db.Queries, device uuid.UUID, summary string) error {
	return q.OpenIncidentOnce(ctx, db.OpenIncidentOnceParams{
		ID: uuid.Must(uuid.NewV7()), DeviceID: device, MaxScore: brokenRiskScore, RuleID: brokenRule, Summary: summary,
	})
}

func (s *Service) incident(ctx context.Context, device uuid.UUID, summary string) {
	if err := openIncident(ctx, db.New(s.pool), device, summary); err != nil {
		slog.Error("mở incident", "device", device, "summary", summary, "err", err)
	}
}

func withDetail(code codes.Code, msg string, detail protoadapt.MessageV1) error {
	st, err := status.New(code, msg).WithDetails(detail)
	if err != nil {
		return status.Error(code, msg)
	}
	return st.Err()
}
