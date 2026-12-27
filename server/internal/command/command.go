// Package command phát lệnh khóa đã ký tới agent. DB là nguồn sự thật; kênh trong RAM chỉ để đánh thức
// stream, nên server khởi động lại không làm mất lệnh.
package command

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const TTL = 7 * 24 * time.Hour

var (
	ErrDeviceNotActive = errors.New("thiết bị không tồn tại hoặc không hoạt động")
	ErrNothingToUnlock = errors.New("thiết bị không có lần khóa nào cần mở")
)

type Service struct {
	dlpv1.UnimplementedCommandServer
	Pool   *pgxpool.Pool
	Signer keyfile.Signer
	// Changed báo lệnh hoặc trạng thái khóa của máy vừa đổi (command có thể là uuid.Nil).
	Changed func(device, command uuid.UUID)

	mu    sync.Mutex
	conns map[uuid.UUID]*conn
}

type conn struct {
	wake   chan struct{}
	cancel context.CancelFunc
}

type Request struct {
	DeviceID       uuid.UUID
	Action         string // SOFT_LOCK, HARD_ISOLATE, UNLOCK
	Reason         string
	IncidentID     *uuid.UUID
	RequestedBy    uuid.UUID
	IdempotencyKey string
	Message        string
	Contact        string
}

// Issue ký và lưu lệnh trong transaction của người gọi. Gọi Notify sau khi COMMIT.
func (s *Service) Issue(ctx context.Context, q *db.Queries, r Request) (db.LockCommand, error) {
	alloc, err := q.AllocateCommandSeq(ctx, r.DeviceID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && alloc.EnrollState != "active") {
		return db.LockCommand{}, ErrDeviceNotActive
	}
	if err != nil {
		return db.LockCommand{}, err
	}
	lockID := uuid.Must(uuid.NewV7())
	if r.Action == "UNLOCK" {
		if alloc.LockID != nil {
			lockID = *alloc.LockID
		} else if lockID, err = q.LatestOutstandingLock(ctx, r.DeviceID); errors.Is(err, pgx.ErrNoRows) {
			return db.LockCommand{}, ErrNothingToUnlock
		} else if err != nil {
			return db.LockCommand{}, err
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	id, expires := uuid.Must(uuid.NewV7()), now.Add(TTL)
	payload, err := chain.Canonical(map[string]any{
		"schema": "dlp.command.v1", "command_id": id, "command_seq": alloc.CommandSeq, "device_id": r.DeviceID,
		"action": r.Action, "lock_id": lockID, "incident_id": r.IncidentID, "origin": "admin", "requested_by": r.RequestedBy,
		"reason": r.Reason, "issued_at": chain.Time(now), "expires_at": chain.Time(expires),
		"params": map[string]any{
			"message": r.Message, "contact": r.Contact, "disconnect_session": r.Action == "HARD_ISOLATE", "deny_logon": false,
		},
	})
	if err != nil {
		return db.LockCommand{}, err
	}
	signature, err := s.Signer.Sign(chain.CommandMessage(payload))
	if err != nil {
		return db.LockCommand{}, err
	}
	keyID := s.Signer.KeyID()
	if err := q.InsertLockCommand(ctx, db.InsertLockCommandParams{
		ID: id, DeviceID: r.DeviceID, CommandSeq: alloc.CommandSeq, Action: r.Action, LockID: lockID, Origin: "admin",
		RequestedBy: &r.RequestedBy, IncidentID: r.IncidentID, Reason: r.Reason, SignedPayload: payload, Signature: signature,
		KeyID: &keyID, CreatedAt: now, ExpiresAt: expires, IdempotencyKey: &r.IdempotencyKey,
	}); err != nil {
		return db.LockCommand{}, err
	}
	replaced, err := q.SupersedePending(ctx, db.SupersedePendingParams{DeviceID: r.DeviceID, CommandSeq: alloc.CommandSeq})
	if err != nil {
		return db.LockCommand{}, err
	}
	for _, old := range replaced {
		s.changed(r.DeviceID, old)
	}
	return q.GetLockCommand(ctx, id)
}

func (s *Service) Notify(device uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.conns[device]; c != nil {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Service) register(device uuid.UUID, c *conn) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns == nil {
		s.conns = map[uuid.UUID]*conn{}
	}
	if old := s.conns[device]; old != nil {
		old.cancel()
	}
	s.conns[device] = c
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.conns[device] == c {
			delete(s.conns, device)
		}
	}
}

func (s *Service) Connect(stream grpc.BidiStreamingServer[dlpv1.AgentCommandMsg, dlpv1.ServerCommandMsg]) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	device := agentauth.From(ctx).DeviceID
	msgs, errs := agentauth.Receive(ctx, stream.Recv)

	select {
	case m := <-msgs:
		if m.GetHello() == nil {
			return status.Error(codes.FailedPrecondition, "tin đầu tiên phải là hello")
		}
		if err := s.reconcile(ctx, device, m.GetHello()); err != nil {
			return err
		}
	case err := <-errs:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := stream.Send(&dlpv1.ServerCommandMsg{Msg: &dlpv1.ServerCommandMsg_Welcome{
		Welcome: &dlpv1.CommandWelcome{ServerTime: timestamppb.Now()},
	}}); err != nil {
		return err
	}

	c := &conn{wake: make(chan struct{}, 1), cancel: cancel}
	defer s.register(device, c)()
	c.wake <- struct{}{}
	sent := map[uuid.UUID]bool{}
	q := db.New(s.Pool)
	for {
		select {
		case <-ctx.Done():
			return status.FromContextError(ctx.Err()).Err()
		case err := <-errs:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-c.wake:
			pending, err := q.ListDeliverableCommands(ctx, device)
			if err != nil {
				return agentauth.Internal("đọc lệnh chờ", err)
			}
			for _, cmd := range pending {
				if sent[cmd.ID] || cmd.KeyID == nil {
					continue
				}
				if err := stream.Send(&dlpv1.ServerCommandMsg{Msg: &dlpv1.ServerCommandMsg_Command{Command: &dlpv1.SignedEnvelope{
					Payload: cmd.SignedPayload, Signature: cmd.Signature, KeyId: *cmd.KeyID,
				}}}); err != nil {
					return err
				}
				sent[cmd.ID] = true
			}
		case m := <-msgs:
			var err error
			switch {
			case m.GetReceived() != nil:
				if id, perr := uuid.Parse(m.GetReceived().CommandId); perr == nil {
					if _, err = q.MarkCommandDelivered(ctx, db.MarkCommandDeliveredParams{ID: id, DeviceID: device}); err == nil {
						s.changed(device, id)
					}
				}
			case m.GetAck() != nil:
				err = s.ack(ctx, device, m.GetAck())
			}
			if status.Code(err) == codes.InvalidArgument {
				return err
			}
			if err != nil {
				return agentauth.Internal("ghi phản hồi lệnh", err)
			}
		}
	}
}

// reconcile chạy trước khi đẩy lệnh tồn đọng, để máy vừa mở bằng mã offline không bị khóa lại oan.
func (s *Service) reconcile(ctx context.Context, device uuid.UUID, h *dlpv1.CommandHello) error {
	state, lockID, err := lockState(h.LockState, h.LockId)
	if err != nil {
		return err
	}
	err = store.Tx(ctx, s.Pool, func(q *db.Queries) error {
		if h.UnlockedOfflineAt.IsValid() && h.SentAt.IsValid() {
			// Chỉ tin khoảng cách giữa hai mốc giờ máy, không tin giờ máy.
			ago := max(0, h.SentAt.AsTime().Sub(h.UnlockedOfflineAt.AsTime()))
			if _, err := q.SupersedeLocksBefore(ctx, db.SupersedeLocksBeforeParams{
				DeviceID: device, UnlockedAt: time.Now().Add(-ago),
			}); err != nil {
				return err
			}
		}
		return q.ApplyDeviceLockState(ctx, db.ApplyDeviceLockStateParams{
			ID: device, LockState: state, LockID: lockID, CommandSeq: int64(h.LastAppliedCommandSeq),
		})
	})
	if err != nil {
		return agentauth.Internal("đối chiếu trạng thái khóa", err)
	}
	s.changed(device, uuid.Nil)
	return nil
}

func (s *Service) changed(device, command uuid.UUID) {
	if s.Changed != nil {
		s.Changed(device, command)
	}
}

func (s *Service) ack(ctx context.Context, device uuid.UUID, a *dlpv1.CommandAck) error {
	id, err := uuid.Parse(a.CommandId)
	if err != nil {
		return status.Error(codes.InvalidArgument, "command_id không hợp lệ")
	}
	result := map[dlpv1.CommandResult]string{
		dlpv1.CommandResult_COMMAND_RESULT_APPLIED: "APPLIED", dlpv1.CommandResult_COMMAND_RESULT_PARTIAL: "PARTIAL",
		dlpv1.CommandResult_COMMAND_RESULT_FAILED: "FAILED",
	}[a.Result]
	state, lockID, err := lockState(a.LockState, a.LockId)
	if err != nil {
		return err
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(a)
	if err != nil || result == "" || strings.Contains(string(raw), `\u0000`) || !json.Valid(raw) {
		return status.Error(codes.InvalidArgument, "ACK không hợp lệ")
	}
	defer s.changed(device, id)
	return store.Tx(ctx, s.Pool, func(q *db.Queries) error {
		cmd, err := q.GetLockCommand(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (cmd.DeviceID != device || cmd.CommandSeq != int64(a.CommandSeq))) {
			slog.Warn("ACK cho lệnh không khớp", "device", device, "command", id)
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.AckCommand(ctx, db.AckCommandParams{ID: id, DeviceID: device, State: result, Ack: raw}); err != nil {
			return err
		}
		// Luôn cập nhật máy, kể cả khi lệnh đã hết hạn phía server: máy khóa thật thì UI phải thấy.
		return q.ApplyAckedLockState(ctx, db.ApplyAckedLockStateParams{
			ID: device, LockState: state, LockID: lockID, CommandSeq: int64(a.CommandSeq),
		})
	})
}

func lockState(s dlpv1.LockState, lockID string) (string, *uuid.UUID, error) {
	name := map[dlpv1.LockState]string{
		dlpv1.LockState_LOCK_STATE_UNLOCKED: "UNLOCKED", dlpv1.LockState_LOCK_STATE_SOFT_LOCKED: "SOFT_LOCKED",
		dlpv1.LockState_LOCK_STATE_HARD_ISOLATED: "HARD_ISOLATED",
	}[s]
	if name == "UNLOCKED" {
		return name, nil, nil
	}
	id, err := uuid.Parse(lockID)
	if name == "" || err != nil {
		return "", nil, status.Error(codes.InvalidArgument, "trạng thái khóa không hợp lệ")
	}
	return name, &id, nil
}
