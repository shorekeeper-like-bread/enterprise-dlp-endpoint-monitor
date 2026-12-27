// Package release phát bản cài agent theo từng vòng và cấp token gỡ cài đặt.
package release

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	MaxPackage   = 200 << 20
	part         = 1 << 20
	UninstallTTL = time.Hour
)

var versionForm = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,5}$`)

// Manifest là phần được ký của một bản phát hành.
type Manifest struct {
	Schema  string `json:"schema"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int    `json:"size"`
}

// Signed là file do sign-release tạo ra trên máy giữ khóa phát hành.
type Signed struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
	KeyID     string `json:"key_id"`
}

func Sign(key keyfile.Signer, version string, pkg []byte) (Signed, error) {
	if !versionForm.MatchString(version) {
		return Signed{}, fmt.Errorf("phiên bản %q phải có dạng 1.2.3", version)
	}
	sum := sha256.Sum256(pkg)
	raw, err := json.Marshal(Manifest{"dlp.update.v1", version, hex.EncodeToString(sum[:]), len(pkg)})
	if err != nil {
		return Signed{}, err
	}
	sig, err := key.Sign(chain.UpdateMessage(raw))
	return Signed{raw, sig, key.KeyID()}, err
}

// Read đọc manifest và kiểm nó đúng là của gói này. Chữ ký do agent kiểm bằng khóa công khai đã cài trên máy.
func (s Signed) Read(pkg []byte) (m Manifest, err error) {
	if err := json.Unmarshal(s.Manifest, &m); err != nil {
		return m, err
	}
	sum := sha256.Sum256(pkg)
	if m.Schema != "dlp.update.v1" || !versionForm.MatchString(m.Version) || m.Size != len(pkg) || m.SHA256 != hex.EncodeToString(sum[:]) {
		return m, errors.New("manifest không khớp file cài đặt")
	}
	if len(pkg) > MaxPackage {
		return m, errors.New("file cài đặt quá lớn")
	}
	return m, nil
}

func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(x), len(y)) {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

type Service struct {
	dlpv1.UnimplementedUpdateServer
	Pool *pgxpool.Pool
}

func (s *Service) Check(ctx context.Context, req *dlpv1.CheckUpdateRequest) (*dlpv1.CheckUpdateResponse, error) {
	r, err := db.New(s.Pool).ReleaseFor(ctx, policy.Bucket(agentauth.From(ctx).DeviceID))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !newer(r.Version, req.CurrentVersion)) {
		return &dlpv1.CheckUpdateResponse{}, nil
	}
	if err != nil {
		return nil, agentauth.Internal("đọc bản phát hành", err)
	}
	return &dlpv1.CheckUpdateResponse{Manifest: &dlpv1.SignedEnvelope{Payload: r.Manifest, Signature: r.Signature, KeyId: r.KeyID}}, nil
}

func (s *Service) Download(req *dlpv1.DownloadRequest, out grpc.ServerStreamingServer[dlpv1.PackageChunk]) error {
	ctx := out.Context()
	q := db.New(s.Pool)
	size, err := q.ReleaseSize(ctx, db.ReleaseSizeParams{Version: req.Version, Bucket: policy.Bucket(agentauth.From(ctx).DeviceID)})
	if errors.Is(err, pgx.ErrNoRows) {
		return status.Error(codes.NotFound, "không có bản này cho máy của bạn")
	}
	// Đọc từng đoạn để nhiều máy tải cùng lúc không ngốn hết bộ nhớ của server.
	for at := int64(0); err == nil && at < size; at += part {
		var b []byte
		if b, err = q.ReleasePart(ctx, db.ReleasePartParams{Version: req.Version, Start: int32(at) + 1, Size: part}); err == nil {
			if err := out.Send(&dlpv1.PackageChunk{Data: b}); err != nil {
				return err
			}
		}
	}
	if err != nil {
		return agentauth.Internal("đọc file cài đặt", err)
	}
	return nil
}

// UninstallToken cho phép gỡ agent khỏi đúng một máy tới giờ `until`. Không cần database, để IT vẫn cấp được khi mất server.
func UninstallToken(key keyfile.Signer, device uuid.UUID, until time.Time) (string, time.Time, error) {
	until = until.UTC().Truncate(time.Second)
	raw, err := json.Marshal(map[string]any{"schema": "dlp.uninstall.v1", "device_id": device, "expires_at": until.Unix()})
	if err != nil {
		return "", until, err
	}
	sig, err := key.Sign(chain.UninstallMessage(raw))
	enc := base64.RawURLEncoding.EncodeToString
	return enc(raw) + "." + enc(sig) + "." + key.KeyID(), until, err
}
