// Package trust phát cho máy trạm bộ pin CA và khóa ký mà nó được tin, để xoay khóa không phải cài lại agent.
// Mỗi bản do một khóa máy trạm đã biết từ trước ký, nên máy đi theo được từ bản này sang bản kế tiếp.
package trust

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keys"
	"congty.vn/dlp/server/internal/pki"
	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
)

const Schema = "dlp.trust.v1"

type Bundle struct {
	Schema   string `json:"schema"`
	Version  int64  `json:"version"`
	IssuedAt string `json:"issued_at"`
	// CAPins là SPKI SHA-256 (hex) của CA đang dùng và CA dự phòng.
	CAPins []string `json:"ca_pins"`
	// Issuer là pin của CA đang cấp chứng chỉ; máy giữ chứng chỉ của CA khác thì xin cấp lại ngay.
	Issuer      string            `json:"issuer"`
	SigningKeys map[string]string `json:"signing_keys"`
}

func want(set *keys.Set) Bundle {
	b := Bundle{Schema: Schema, Issuer: hex.EncodeToString(pki.SPKIPin(set.CA.Cert)), SigningKeys: map[string]string{}}
	for _, p := range set.Pins {
		b.CAPins = append(b.CAPins, hex.EncodeToString(p))
	}
	for id, k := range set.SigningKeys {
		b.SigningKeys[id] = hex.EncodeToString(k)
	}
	return b
}

func same(a, b Bundle) bool {
	x, errX := json.Marshal([]any{a.CAPins, a.Issuer, a.SigningKeys})
	y, errY := json.Marshal([]any{b.CAPins, b.Issuer, b.SigningKeys})
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// Sync ghi một bản mới nếu bộ khóa của server đã khác bản phát gần nhất. Trả phiên bản đang hiệu lực.
func Sync(ctx context.Context, pool *pgxpool.Pool, set *keys.Set) (version uint64, err error) {
	err = store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := q.LockTrust(ctx); err != nil {
			return err
		}
		b := want(set)
		last, err := q.LatestTrust(ctx)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			var have Bundle
			if err := json.Unmarshal(last.Payload, &have); err != nil {
				return err
			}
			if same(have, b) {
				version = uint64(last.Version)
				return nil
			}
		}
		// Lấy giờ làm số phiên bản: DB khôi phục từ bản cũ vẫn không sinh ra số nhỏ hơn số máy trạm đang giữ.
		now := time.Now()
		b.Version, b.IssuedAt = max(last.Version+1, now.Unix()), chain.Time(now)
		payload, err := chain.Canonical(b)
		if err != nil {
			return err
		}
		signature, err := set.Command.Sign(chain.TrustMessage(payload))
		if err != nil {
			return err
		}
		version = uint64(b.Version)
		slog.Info("phát bộ khóa tin cậy mới", "version", b.Version, "signing_keys", len(b.SigningKeys))
		return q.InsertTrust(ctx, db.InsertTrustParams{Version: b.Version, Payload: payload, Signature: signature, KeyID: set.Command.KeyID()})
	})
	return version, err
}

// Next trả bản kế tiếp sau bản máy đang giữ, và ghi lại máy đang giữ bản nào.
func Next(q *db.Queries) func(context.Context, uuid.UUID, uint64) (*dlpv1.SignedEnvelope, error) {
	return func(ctx context.Context, device uuid.UUID, have uint64) (*dlpv1.SignedEnvelope, error) {
		if err := q.SetTrustVersion(ctx, db.SetTrustVersionParams{ID: device, TrustVersion: int64(have)}); err != nil {
			return nil, err
		}
		b, err := q.NextTrust(ctx, int64(have))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return &dlpv1.SignedEnvelope{Payload: b.Payload, Signature: b.Signature, KeyId: b.KeyID}, nil
	}
}

// Lag đếm những gì còn phụ thuộc khóa cũ.
func Lag(ctx context.Context, q *db.Queries, set *keys.Set) (db.TrustLagRow, error) {
	last, err := q.LatestTrust(ctx)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return db.TrustLagRow{}, err
	}
	var have Bundle
	if err == nil {
		if err := json.Unmarshal(last.Payload, &have); err != nil {
			return db.TrustLagRow{}, err
		}
	}
	if !same(have, want(set)) {
		return db.TrustLagRow{}, errors.New("server chưa chạy với bộ khóa này; khởi động lại dlp-server rồi thử lại")
	}
	return q.TrustLag(ctx, db.TrustLagParams{Version: last.Version, Issuer: set.CA.Cert.SubjectKeyId, KeyID: set.Command.KeyID()})
}

// Accept kiểm một bản như máy trạm: chữ ký của khóa đang tin, mới hơn, và không rỗng. Dùng cho agent giả lập.
func Accept(e *dlpv1.SignedEnvelope, have uint64, known map[string][]byte) (*Bundle, error) {
	key := known[e.GetKeyId()]
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, chain.TrustMessage(e.Payload), e.Signature) {
		return nil, errors.New("chữ ký bộ khóa tin cậy sai")
	}
	var b Bundle
	if err := json.Unmarshal(e.Payload, &b); err != nil {
		return nil, err
	}
	if b.Schema != Schema || uint64(b.Version) <= have || len(b.CAPins) == 0 || len(b.SigningKeys) == 0 || !slices.Contains(b.CAPins, b.Issuer) {
		return nil, errors.New("bộ khóa tin cậy không hợp lệ")
	}
	return &b, nil
}
