// Package simagent là agent giả lập phía giao thức: ghi danh, giữ spool, ký batch, nhận lệnh.
// Dùng cho agent-sim và test tích hợp; không thu thập gì từ máy thật.
package simagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/trust"
)

type Target struct {
	Addr       string
	ServerName string
	Pins       [][]byte
}

type Identity struct {
	DeviceID     string
	Key          *ecdsa.PrivateKey
	Cert         tls.Certificate
	SigningKeys  map[string][]byte
	TrustVersion uint64
	RecoveryKey  []byte
	Active       bool
}

func (t Target) tlsConfig(id *Identity) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: t.ServerName,
		// Thay việc kiểm theo kho CA của máy bằng pin SPKI của CA trung gian nội bộ.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			roots := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				if slices.ContainsFunc(t.Pins, func(p []byte) bool { return bytes.Equal(p, pki.SPKIPin(c)) }) {
					roots.AddCert(c)
				}
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: t.ServerName})
			return err
		},
	}
	if id != nil {
		// Luôn gửi chứng chỉ, kể cả khi không khớp CA server gợi ý, để server là bên quyết định.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &id.Cert, nil }
	}
	return cfg
}

func (t Target) Dial(id *Identity) (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///"+t.Addr, grpc.WithTransportCredentials(credentials.NewTLS(t.tlsConfig(id))),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.5, MaxDelay: time.Minute}, MinConnectTimeout: 10 * time.Second,
		}))
}

func CSR(key *ecdsa.PrivateKey) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
}

func (t Target) Enroll(ctx context.Context, token, serial string) (*Identity, error) {
	return t.EnrollAs(ctx, token, serial, "SIM-"+serial)
}

func (t Target) EnrollAs(ctx context.Context, token, serial, hostname string) (*Identity, error) {
	return t.EnrollMachine(ctx, token, serial, &dlpv1.MachineInfo{Hostname: hostname})
}

func (t Target) EnrollMachine(ctx context.Context, token, serial string, m *dlpv1.MachineInfo) (*Identity, error) {
	key, err := pki.NewKey()
	if err != nil {
		return nil, err
	}
	csr, err := CSR(key)
	if err != nil {
		return nil, err
	}
	conn, err := t.Dial(nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	res, err := dlpv1.NewEnrollmentClient(conn).Enroll(ctx, &dlpv1.EnrollRequest{
		Token: token, CsrDer: csr, SerialNumber: serial, Hostname: m.Hostname, Machine: m, OsPlatform: "windows",
		OsVersion: "11.0.26300", AgentVersion: "sim", Capabilities: []string{"simulated"},
	})
	if err != nil {
		return nil, err
	}
	return &Identity{
		DeviceID: res.DeviceId, Key: key, Cert: tls.Certificate{Certificate: res.CertificateChainDer, PrivateKey: key},
		SigningKeys: res.SigningKeys, TrustVersion: res.TrustVersion, RecoveryKey: res.RecoveryKey, Active: res.Active,
	}, nil
}

// Refresh đi theo các lần xoay khóa của server: nhận từng bộ khóa tin cậy, rồi xin chứng chỉ của CA mới nếu cần.
func (t *Target) Refresh(ctx context.Context, id *Identity) error {
	for {
		conn, err := t.Dial(id)
		if err != nil {
			return err
		}
		defer conn.Close()
		res, err := dlpv1.NewPolicyClient(conn).GetBundle(ctx, &dlpv1.GetBundleRequest{CurrentVersion: math.MaxInt64, CurrentTrustVersion: id.TrustVersion})
		if err != nil || res.Trust == nil {
			return err
		}
		b, err := trust.Accept(res.Trust, id.TrustVersion, id.SigningKeys)
		if err != nil {
			return err
		}
		t.Pins, id.SigningKeys, id.TrustVersion = nil, map[string][]byte{}, uint64(b.Version)
		for _, p := range b.CAPins {
			raw, err := hex.DecodeString(p)
			if err != nil {
				return err
			}
			t.Pins = append(t.Pins, raw)
		}
		for name, k := range b.SigningKeys {
			if id.SigningKeys[name], err = hex.DecodeString(k); err != nil {
				return err
			}
		}
		ca, err := x509.ParseCertificate(id.Cert.Certificate[1])
		if err != nil {
			return err
		}
		if hex.EncodeToString(pki.SPKIPin(ca)) == b.Issuer {
			continue
		}
		csr, err := CSR(id.Key)
		if err != nil {
			return err
		}
		renewed, err := dlpv1.NewEnrollmentClient(conn).RenewCertificate(ctx, &dlpv1.RenewRequest{CsrDer: csr})
		if err != nil {
			return err
		}
		id.Cert = tls.Certificate{Certificate: renewed.CertificateChainDer, PrivateKey: id.Key}
	}
}

// Spool giữ event tới khi server xác nhận, giống hàng đợi bền trên máy thật.
type Spool struct {
	id     *Identity
	Stream string

	mu       sync.Mutex
	seq      uint64
	head     []byte
	acked    uint64
	ackedTip []byte
	events   []*dlpv1.AuditEvent
	Clock    func() time.Time // giờ máy trạm, mặc định time.Now
}

// Event là event có đủ luật và sự cố, dùng cho demo.
type Event struct {
	Type, Category, Severity string
	Risk                     int
	Rules                    []map[string]any
	Incident                 *uuid.UUID
	Details                  map[string]any
}

func NewSpool(id *Identity, stream string) *Spool {
	g := chain.Genesis(id.DeviceID, stream)
	return &Spool{id: id, Stream: stream, head: g, ackedTip: g}
}

// Resume nối tiếp một chuỗi đã có trên server.
func (s *Spool) Resume(seq uint64, head []byte) {
	s.seq, s.acked, s.head, s.ackedTip = seq, seq, head, head
}

// Add tạo event giả có kích thước gần thật.
func (s *Spool) Add(eventType, category, severity string, risk int, details map[string]any) error {
	return s.AddEvent(Event{Type: eventType, Category: category, Severity: severity, Risk: risk, Details: details})
}

func (s *Spool) AddEvent(e Event) error {
	now := time.Now()
	if s.Clock != nil {
		now = s.Clock()
	}
	if e.Rules == nil {
		e.Rules = []map[string]any{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	payload, err := chain.Canonical(map[string]any{
		"schema": "dlp.audit_event.v1", "event_id": uuid.Must(uuid.NewV7()), "device_id": s.id.DeviceID, "user_id": nil,
		"stream": s.Stream, "seq": s.seq + 1, "occurred_at": chain.Time(now), "boot_id": s.id.DeviceID, "mono_ms": now.UnixMilli(),
		"event_type": e.Type, "category": e.Category, "severity": e.Severity, "policy_version": 1, "rules": e.Rules,
		"risk_score": e.Risk, "incident_id": e.Incident, "details": e.Details,
	})
	if err != nil {
		return err
	}
	s.append(&dlpv1.AuditEvent{Payload: payload}, chain.PayloadHash(payload))
	return nil
}

// AddRaw thêm payload tùy ý để thử event hỏng; AddTombstone thêm event đã bị bỏ do spool đầy.
func (s *Spool) AddRaw(payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.append(&dlpv1.AuditEvent{Payload: payload}, chain.PayloadHash(payload))
}

func (s *Spool) AddTombstone(payloadHash []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.append(&dlpv1.AuditEvent{Tombstone: true, PayloadSha256: payloadHash}, payloadHash)
}

func (s *Spool) append(e *dlpv1.AuditEvent, payloadHash []byte) {
	s.seq++
	s.head = chain.EventHash(s.head, payloadHash)
	e.Seq, e.EventHash = s.seq, s.head
	s.events = append(s.events, e)
}

func (s *Spool) State() (lastSeq uint64, head []byte, pending int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq, s.head, len(s.events)
}

// Batch ký tối đa n event cũ nhất chưa được xác nhận; nil nếu không còn gì.
func (s *Spool) Batch(n int) (*dlpv1.AuditBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := slices.Clone(s.events[:min(n, len(s.events))])
	if len(events) == 0 {
		return nil, nil
	}
	last := events[len(events)-1]
	b := &dlpv1.AuditBatch{
		BatchId: uuid.Must(uuid.NewV7()).String(), DeviceId: s.id.DeviceID, Stream: dlpv1.AuditStream_AUDIT_STREAM_SECURITY,
		FirstSeq: events[0].Seq, LastSeq: last.Seq, PrevHash: s.ackedTip, HeadHash: last.EventHash, Events: events,
	}
	if s.Stream == chain.StreamWeb {
		b.Stream = dlpv1.AuditStream_AUDIT_STREAM_WEB
	}
	return b, Sign(s.id, b, s.Stream)
}

func Sign(id *Identity, b *dlpv1.AuditBatch, stream string) error {
	spki, err := x509.MarshalPKIXPublicKey(id.Key.Public())
	if err != nil {
		return err
	}
	digest := sha256.Sum256(chain.BatchMessage(id.DeviceID, stream, b.FirstSeq, b.LastSeq, b.HeadHash))
	b.KeyId = chain.DeviceKeyID(spki)
	b.Signature, err = ecdsa.SignASN1(rand.Reader, id.Key, digest[:])
	return err
}

// Ack bỏ khỏi spool mọi event server đã COMMIT.
func (s *Spool) Ack(through uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int(through - s.acked)
	if through < s.acked || n > len(s.events) {
		return errors.New("server xác nhận seq chưa từng gửi")
	}
	if n > 0 {
		s.ackedTip = s.events[n-1].EventHash
		s.events = slices.Delete(s.events, 0, n)
		s.acked = through
	}
	return nil
}

type Command struct {
	CommandID  string    `json:"command_id"`
	CommandSeq uint64    `json:"command_seq"`
	DeviceID   string    `json:"device_id"`
	Action     string    `json:"action"`
	LockID     string    `json:"lock_id"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// Locker kiểm lệnh đúng thứ tự đặc tả: chữ ký trên byte gốc, rồi máy, hạn, seq. Chỉ đổi trạng thái trong RAM.
type Locker struct {
	ID         *Identity
	LastSeq    uint64
	State      dlpv1.LockState
	LockID     string
	UnlockedAt time.Time
	// Outcome chọn kết quả giả cho một lệnh; nil là luôn thành công. Trả thời gian trễ trước khi ACK.
	Outcome func(*Command) (dlpv1.CommandResult, []*dlpv1.CommandStep, time.Duration)
	lastAck *dlpv1.CommandAck
}

func (l *Locker) Verify(env *dlpv1.SignedEnvelope, now time.Time) (*Command, error) {
	key := l.ID.SigningKeys[env.KeyId]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, chain.CommandMessage(env.Payload), env.Signature) {
		return nil, errors.New("chữ ký lệnh sai")
	}
	var c Command
	if err := json.Unmarshal(env.Payload, &c); err != nil {
		return nil, err
	}
	switch {
	case c.DeviceID != l.ID.DeviceID:
		return nil, errors.New("lệnh dành cho máy khác")
	case now.After(c.ExpiresAt):
		return nil, errors.New("lệnh hết hạn")
	case c.CommandSeq <= l.LastSeq:
		return nil, errors.New("lệnh phát lại")
	}
	return &c, nil
}

func (l *Locker) hello() *dlpv1.CommandHello {
	if l.State == dlpv1.LockState_LOCK_STATE_UNSPECIFIED {
		l.State = dlpv1.LockState_LOCK_STATE_UNLOCKED
	}
	h := &dlpv1.CommandHello{LastAppliedCommandSeq: l.LastSeq, LockState: l.State, LockId: l.LockID, SentAt: timestamppb.Now()}
	if !l.UnlockedAt.IsZero() {
		h.UnlockedOfflineAt = timestamppb.New(l.UnlockedAt)
	}
	return h
}

// Serve giữ kênh lệnh tới khi ctx hủy hoặc đứt kết nối. onCommand được gọi sau khi đã gửi ACK.
func (l *Locker) Serve(ctx context.Context, conn grpc.ClientConnInterface, onCommand func(*Command)) error {
	stream, err := dlpv1.NewCommandClient(conn).Connect(ctx)
	if err != nil {
		return err
	}
	send := func(m *dlpv1.AgentCommandMsg) error { return stream.Send(m) }
	if err := send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Hello{Hello: l.hello()}}); err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	l.UnlockedAt = time.Time{}
	offset := time.Until(first.GetWelcome().GetServerTime().AsTime())
	for {
		m, err := stream.Recv()
		if err != nil {
			return err
		}
		received := timestamppb.Now()
		c, err := l.Verify(m.GetCommand(), time.Now().Add(offset))
		if err != nil {
			// Server gửi lại vì mất ACK: trả lại đúng ACK cũ, không áp lần hai.
			if l.lastAck != nil && l.lastAck.CommandSeq == l.LastSeq {
				if err := send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Ack{Ack: l.lastAck}}); err != nil {
					return err
				}
			}
			continue
		}
		if err := send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Received{Received: &dlpv1.CommandReceived{CommandId: c.CommandID}}}); err != nil {
			return err
		}
		result, steps := dlpv1.CommandResult_COMMAND_RESULT_APPLIED, []*dlpv1.CommandStep{{Name: "simulated", Status: "ok"}}
		if l.Outcome != nil {
			var delay time.Duration
			result, steps, delay = l.Outcome(c)
			time.Sleep(delay)
		}
		before, beforeID := l.State, l.LockID
		l.LastSeq, l.LockID = c.CommandSeq, c.LockID
		switch c.Action {
		case "SOFT_LOCK":
			l.State = dlpv1.LockState_LOCK_STATE_SOFT_LOCKED
		case "HARD_ISOLATE":
			l.State = dlpv1.LockState_LOCK_STATE_HARD_ISOLATED
		default:
			l.State, l.LockID = dlpv1.LockState_LOCK_STATE_UNLOCKED, ""
		}
		if result == dlpv1.CommandResult_COMMAND_RESULT_FAILED {
			l.State, l.LockID = before, beforeID
		}
		l.lastAck = &dlpv1.CommandAck{
			CommandId: c.CommandID, CommandSeq: c.CommandSeq, LockId: l.LockID, Result: result,
			ReceivedAt: received, AppliedAt: timestamppb.Now(), LockState: l.State,
			Steps: steps,
		}
		if err := send(&dlpv1.AgentCommandMsg{Msg: &dlpv1.AgentCommandMsg_Ack{Ack: l.lastAck}}); err != nil {
			return err
		}
		if onCommand != nil {
			onCommand(c)
		}
	}
}
