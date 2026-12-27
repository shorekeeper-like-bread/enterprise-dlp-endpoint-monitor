// Package agentauth xác định danh tính thiết bị từ chứng chỉ mTLS và quyết định RPC nào được gọi.
package agentauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/store/db"
)

type Identity struct {
	DeviceID uuid.UUID
	Cert     *x509.Certificate
	Key      *ecdsa.PublicKey
}

type identityKey struct{}

// From chỉ gọi trong handler đã qua interceptor.
func From(ctx context.Context) Identity { return ctx.Value(identityKey{}).(Identity) }

type Auth struct {
	q *db.Queries

	mu      sync.Mutex
	streams map[uuid.UUID]map[*context.CancelFunc]struct{}
}

func New(q *db.Queries) *Auth {
	return &Auth{q: q, streams: map[uuid.UUID]map[*context.CancelFunc]struct{}{}}
}

// Disconnect cắt ngay mọi stream đang mở của một máy vừa bị thu hồi.
func (a *Auth) Disconnect(device uuid.UUID) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for cancel := range a.streams[device] {
		(*cancel)()
	}
}

func (a *Auth) track(ctx context.Context, id Identity) (context.Context, func()) {
	// Stream sống tối đa tới lúc chứng chỉ hết hạn.
	ctx, cancel := context.WithDeadline(ctx, id.Cert.NotAfter)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.streams[id.DeviceID] == nil {
		a.streams[id.DeviceID] = map[*context.CancelFunc]struct{}{}
	}
	a.streams[id.DeviceID][&cancel] = struct{}{}
	return ctx, func() {
		cancel()
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.streams[id.DeviceID], &cancel)
		if len(a.streams[id.DeviceID]) == 0 {
			delete(a.streams, id.DeviceID)
		}
	}
}

func (a *Auth) authorize(ctx context.Context, method string) (context.Context, error) {
	if method == dlpv1.Enrollment_Enroll_FullMethodName {
		return ctx, nil
	}
	p, _ := peer.FromContext(ctx)
	if p == nil {
		return nil, status.Error(codes.Unauthenticated, "không có thông tin kết nối")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return nil, status.Error(codes.Unauthenticated, "thiếu chứng chỉ thiết bị")
	}
	cert := info.State.PeerCertificates[0]
	device, err := pki.DeviceID(cert)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "loại khóa thiết bị không hỗ trợ")
	}
	row, err := a.q.GetCertificateAuth(ctx, pki.SerialHex(cert))
	if errors.Is(err, pgx.ErrNoRows) {
		// Tầng TLS đã kiểm chứng chỉ do CA của ta cấp. DB vừa khôi phục có thể chưa biết chứng chỉ gia hạn sau bản sao lưu.
		pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		n, adoptErr := a.q.AdoptCertificate(ctx, db.AdoptCertificateParams{
			SerialHex: pki.SerialHex(cert), DeviceID: device, SpkiSha256: pin[:], SpkiDer: cert.RawSubjectPublicKeyInfo, NotAfter: cert.NotAfter, IssuedAt: cert.NotBefore, IssuerKeyID: cert.AuthorityKeyId,
		})
		if adoptErr != nil {
			return nil, Internal("nhận lại chứng chỉ", adoptErr)
		}
		if n == 0 {
			return nil, status.Error(codes.Unauthenticated, "chứng chỉ không có trong hệ thống")
		}
		slog.Warn("nhận lại chứng chỉ cấp sau bản sao lưu", "device", device)
		row, err = a.q.GetCertificateAuth(ctx, pki.SerialHex(cert))
	}
	if err != nil {
		return nil, Internal("tra chứng chỉ", err)
	}
	if row.RevokedAt != nil || row.DeviceID != device || row.EnrollState == "revoked" || row.EnrollState == "retired" {
		return nil, status.Error(codes.PermissionDenied, "thiết bị hoặc chứng chỉ đã bị thu hồi")
	}
	if method != dlpv1.Enrollment_RenewCertificate_FullMethodName {
		if time.Now().After(cert.NotAfter) {
			return nil, status.Error(codes.Unauthenticated, "chứng chỉ hết hạn, chỉ được gọi RenewCertificate")
		}
		if row.EnrollState != "active" && method != dlpv1.Enrollment_ReportMachine_FullMethodName {
			return nil, status.Error(codes.FailedPrecondition, "thiết bị đang chờ duyệt")
		}
	}
	return context.WithValue(ctx, identityKey{}, Identity{DeviceID: device, Cert: cert, Key: key}), nil
}

func (a *Auth) Unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	ctx, err := a.authorize(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	return next(ctx, req)
}

type trackedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s trackedStream) Context() context.Context { return s.ctx }

func (a *Auth) Stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
	ctx, err := a.authorize(ss.Context(), info.FullMethod)
	if err != nil {
		return err
	}
	ctx, release := a.track(ctx, From(ctx))
	defer release()
	return next(srv, trackedStream{ss, ctx})
}

// Receive chuyển Recv chặn thành channel để handler dừng được ngay khi ctx bị hủy. Trả về khi
// handler kết thúc thì gRPC đóng stream và goroutine này tự thoát.
func Receive[T any](ctx context.Context, recv func() (T, error)) (<-chan T, <-chan error) {
	msgs, errs := make(chan T), make(chan error, 1)
	go func() {
		for {
			m, err := recv()
			if err != nil {
				errs <- err
				return
			}
			select {
			case msgs <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	return msgs, errs
}

// Internal ghi lỗi thật vào log server và trả thông báo chung cho agent.
func Internal(what string, err error) error {
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, "đã hủy")
	}
	slog.Error(what, "err", err)
	return status.Error(codes.Unavailable, "lỗi máy chủ, thử lại sau")
}
