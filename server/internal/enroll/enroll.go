// Package enroll ghi danh thiết bị mới và gia hạn chứng chỉ.
package enroll

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/guard"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

type Service struct {
	dlpv1.UnimplementedEnrollmentServer
	// Changed báo thông tin của một máy vừa đổi.
	Changed     func(device uuid.UUID)
	Pool        *pgxpool.Pool
	CA          pki.CA
	Pins        [][]byte
	SigningKeys map[string][]byte
	Master      []byte
	// TrustVersion là phiên bản của Pins và SigningKeys.
	TrustVersion uint64
	Tokens       *guard.Guard // chặn dò mã cài
}

func (s *Service) Enroll(ctx context.Context, req *dlpv1.EnrollRequest) (*dlpv1.EnrollResponse, error) {
	serialNumber, hostname := strings.TrimSpace(req.SerialNumber), strings.TrimSpace(req.Hostname)
	if serialNumber == "" || hostname == "" || len(serialNumber) > 128 || len(hostname) > 255 || len(req.Capabilities) > 64 ||
		!slices.Contains([]string{"windows", "linux", "macos"}, req.OsPlatform) {
		return nil, status.Error(codes.InvalidArgument, "thông tin thiết bị không hợp lệ")
	}
	ip := netip.IPv6Unspecified()
	if p, ok := peer.FromContext(ctx); ok {
		ip = guard.IP(p.Addr.String())
	}
	if s.Tokens.Enter(ip) > 0 {
		return nil, status.Error(codes.ResourceExhausted, "địa chỉ này dùng mã cài sai quá nhiều lần, thử lại sau")
	}
	wrong := false
	defer func() { s.Tokens.Done(ip, wrong) }()
	machine := cleanMachine(req.Machine)
	device := uuid.Must(uuid.NewV7())
	var cert *x509.Certificate
	recoveryKey, err := chain.RecoveryKey(s.Master, device.String())
	if err != nil {
		return nil, agentauth.Internal("suy khóa khôi phục", err)
	}
	active := false
	err = store.Tx(ctx, s.Pool, func(q *db.Queries) error {
		hash := sha256.Sum256([]byte(req.Token))
		token, err := q.UseEnrollmentToken(ctx, db.UseEnrollmentTokenParams{TokenSha256: hash[:], Serial: serialNumber})
		if errors.Is(err, pgx.ErrNoRows) {
			wrong = true
			return status.Error(codes.PermissionDenied, "token không hợp lệ, đã dùng hoặc hết hạn")
		}
		if err != nil {
			return err
		}
		// Ký sau khi token đúng: ký tốn CPU, không làm cho người lạ. Trả lỗi thì lần dùng token cũng được hoàn lại.
		if cert, err = s.CA.IssueDevice(req.CsrDer, device, time.Now()); err != nil {
			return status.Errorf(codes.InvalidArgument, "CSR không hợp lệ: %v", err)
		}
		known, err := q.SerialStates(ctx, serialNumber)
		if err != nil {
			return err
		}
		if slices.Contains(known, "revoked") {
			return status.Error(codes.AlreadyExists, "serial này thuộc một máy đã bị thu hồi; admin phải cho máy đó nghỉ hẳn trước")
		}
		// Serial đã có trong danh sách thì luôn chờ người xác nhận, kể cả mã cài tự kích hoạt: serial do máy tự khai.
		if len(known) == 0 && token.OwnerUserID != nil && !token.RequireApproval {
			if active, err = q.HasAckedNotice(ctx, *token.OwnerUserID); err != nil {
				return err
			}
		}
		state := "pending"
		if active {
			state = "active"
		}
		var department *string
		if token.Department != "" {
			department = &token.Department
		}
		if err := q.CreateDevice(ctx, db.CreateDeviceParams{
			ID: device, Hostname: hostname, SerialNumber: serialNumber, OwnerUserID: token.OwnerUserID,
			OsPlatform: req.OsPlatform, OsVersion: req.OsVersion, AgentVersion: req.AgentVersion,
			Capabilities: append([]string{}, req.Capabilities...), EnrollState: state,
			Manufacturer: machine.Manufacturer, Model: machine.Model, LogonAccount: machine.LogonAccount, LogonName: machine.LogonName, Department: department, Hardware: hardware(req.Machine.GetHardware()),
		}); err != nil {
			return err
		}
		for _, stream := range chain.Streams {
			if err := q.CreateChainHead(ctx, db.CreateChainHeadParams{
				DeviceID: device, Stream: stream, HeadHash: chain.Genesis(device.String(), stream),
			}); err != nil {
				return err
			}
		}
		return saveCertificate(ctx, q, device, cert)
	})
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.ConstraintName == "devices_serial_live_idx":
		// Hai máy cùng serial ghi danh đúng một lúc; agent thử lại thì vào danh sách chờ.
		return nil, status.Error(codes.AlreadyExists, "serial này vừa được một máy khác ghi danh")
	case slices.Contains([]codes.Code{codes.PermissionDenied, codes.InvalidArgument, codes.AlreadyExists}, status.Code(err)):
		return nil, err
	case err != nil:
		return nil, agentauth.Internal("ghi danh", err)
	}
	s.changed(device)
	return &dlpv1.EnrollResponse{
		DeviceId: device.String(), CertificateChainDer: [][]byte{cert.Raw, s.CA.Cert.Raw}, CaSpkiPins: s.Pins,
		SigningKeys: s.SigningKeys, RecoveryKey: recoveryKey, ServerTime: timestamppb.Now(), Active: active, TrustVersion: s.TrustVersion,
	}, nil
}

// ReportMachine cập nhật máy là loại nào và ai đang dùng. Lúc cài thường chưa có ai đăng nhập nên agent báo lại sau.
func (s *Service) ReportMachine(ctx context.Context, req *dlpv1.MachineInfo) (*dlpv1.ReportMachineResponse, error) {
	id, m := agentauth.From(ctx), cleanMachine(req)
	if err := db.New(s.Pool).UpdateMachineInfo(ctx, db.UpdateMachineInfoParams{
		ID: id.DeviceID, Hostname: m.Hostname, Manufacturer: m.Manufacturer, Model: m.Model, LogonAccount: m.LogonAccount, LogonName: m.LogonName, Hardware: hardware(req.GetHardware()),
	}); err != nil {
		return nil, agentauth.Internal("cập nhật thông tin máy", err)
	}
	s.changed(id.DeviceID)
	return &dlpv1.ReportMachineResponse{}, nil
}

func (s *Service) changed(device uuid.UUID) {
	if s.Changed != nil {
		s.Changed(device)
	}
}

const maxMachineText = 200

// clean bỏ ký tự điều khiển và cắt chuỗi quá dài: dữ liệu này do máy trạm khai.
func clean(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > maxMachineText {
		s = string(r[:maxMachineText])
	}
	return s
}

// Hardware là cấu hình máy, lưu nguyên dạng JSON này trong devices.hardware.
type Hardware struct {
	CPU     string   `json:"cpu,omitempty"`
	Threads uint32   `json:"threads,omitempty"`
	RAMMB   uint32   `json:"ram_mb,omitempty"`
	Disks   []Disk   `json:"disks,omitempty"`
	GPUs    []string `json:"gpus,omitempty"`
	OSName  string   `json:"os_name,omitempty"`
}

type Disk struct {
	Model  string `json:"model"`
	SizeGB uint32 `json:"size_gb"`
}

const maxParts = 16

func hardware(h *dlpv1.Hardware) []byte {
	out := Hardware{CPU: clean(h.GetCpu()), Threads: h.GetThreads(), RAMMB: h.GetRamMb(), OSName: clean(h.GetOsName())}
	for _, d := range h.GetDisks()[:min(len(h.GetDisks()), maxParts)] {
		out.Disks = append(out.Disks, Disk{clean(d.GetModel()), d.GetSizeGb()})
	}
	for _, g := range h.GetGpus()[:min(len(h.GetGpus()), maxParts)] {
		out.GPUs = append(out.GPUs, clean(g))
	}
	raw, _ := json.Marshal(out)
	return raw
}

func cleanMachine(m *dlpv1.MachineInfo) *dlpv1.MachineInfo {
	return &dlpv1.MachineInfo{
		Hostname: clean(m.GetHostname()), Manufacturer: clean(m.GetManufacturer()), Model: clean(m.GetModel()),
		LogonAccount: clean(m.GetLogonAccount()), LogonName: clean(m.GetLogonName()),
	}
}

func (s *Service) RenewCertificate(ctx context.Context, req *dlpv1.RenewRequest) (*dlpv1.RenewResponse, error) {
	id := agentauth.From(ctx)
	cert, err := s.CA.IssueDevice(req.CsrDer, id.DeviceID, time.Now())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "CSR không hợp lệ: %v", err)
	}
	// Chứng chỉ cũ tự hết hạn: thu hồi ngay sẽ khóa máy ngoài cửa nếu phản hồi này bị mất.
	if err := saveCertificate(ctx, db.New(s.Pool), id.DeviceID, cert); err != nil {
		return nil, agentauth.Internal("gia hạn chứng chỉ", err)
	}
	return &dlpv1.RenewResponse{CertificateChainDer: [][]byte{cert.Raw, s.CA.Cert.Raw}}, nil
}

func saveCertificate(ctx context.Context, q *db.Queries, device uuid.UUID, cert *x509.Certificate) error {
	return q.CreateDeviceCertificate(ctx, db.CreateDeviceCertificateParams{
		SerialHex: pki.SerialHex(cert), DeviceID: device, SpkiSha256: pki.SPKIPin(cert),
		SpkiDer: cert.RawSubjectPublicKeyInfo, NotAfter: cert.NotAfter, IssuerKeyID: cert.AuthorityKeyId,
	})
}
