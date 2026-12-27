package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/event"
	"congty.vn/dlp/server/internal/store/db"
)

// EventReport là kết quả kiểm một event: nội dung, mắt xích trước, và đường nối tới batch thiết bị đã ký.
type EventReport struct {
	Valid     bool   `json:"valid"`
	Content   bool   `json:"content"`   // payload và cột tra cứu khớp event_hash
	Previous  bool   `json:"previous"`  // prev_hash khớp event liền trước
	Batch     bool   `json:"batch"`     // nối tới head_hash của batch
	Signature bool   `json:"signature"` // chữ ký của thiết bị trên batch
	Tombstone bool   `json:"tombstone"`
	KeyID     string `json:"key_id"`
	LastSeq   int64  `json:"batch_last_seq"`
}

func Event(ctx context.Context, q *db.Queries, a db.AuditLog) (r EventReport, err error) {
	payloadHash, want := chain.PayloadHash(a.PayloadRaw), event.Columns{}
	if r.Tombstone = len(a.PayloadRaw) == 0; r.Tombstone {
		payloadHash = tombstoneHash(a.Details)
		want = event.Tombstone(payloadHash, a.Stream, a.ReceivedAt)
	} else {
		want, _ = event.Parse(a.PayloadRaw, a.DeviceID, a.Stream, uint64(a.Seq), a.ReceivedAt)
	}
	r.Content = bytes.Equal(chain.EventHash(a.PrevHash, payloadHash), a.EventHash) && matches(a, want)

	if a.Seq == 1 {
		r.Previous = bytes.Equal(a.PrevHash, chain.Genesis(a.DeviceID.String(), a.Stream))
	} else if prev, err := q.GetEventHash(ctx, db.GetEventHashParams{Stream: a.Stream, DeviceID: a.DeviceID, Seq: a.Seq - 1}); err == nil {
		r.Previous = bytes.Equal(a.PrevHash, prev)
	}

	b, err := q.GetBatch(ctx, a.BatchID)
	if err != nil {
		return r, nil // mất batch: để false, vẫn trả kết quả cho người điều tra
	}
	r.KeyID, r.LastSeq = b.KeyID, b.LastSeq
	rows, err := q.ListBatchHashes(ctx, db.ListBatchHashesParams{
		Stream: a.Stream, DeviceID: a.DeviceID, ReceivedAt: a.ReceivedAt, BatchID: a.BatchID, FromSeq: a.Seq,
	})
	if err != nil {
		return r, err
	}
	head := a.PrevHash
	for _, e := range rows {
		h := chain.PayloadHash(e.PayloadRaw)
		if len(e.PayloadRaw) == 0 {
			h = tombstoneHash(e.Details)
		}
		head = chain.EventHash(head, h)
	}
	r.Batch = b.DeviceID == a.DeviceID && b.Stream == a.Stream && int64(len(rows)) == b.LastSeq-a.Seq+1 && bytes.Equal(head, b.HeadHash)

	spkis, err := q.ListDeviceKeys(ctx, a.DeviceID)
	if err != nil {
		return r, err
	}
	digest := sha256.Sum256(chain.BatchMessage(a.DeviceID.String(), b.Stream, uint64(b.FirstSeq), uint64(b.LastSeq), b.HeadHash))
	for _, der := range spkis {
		if chain.DeviceKeyID(der) != b.KeyID {
			continue
		}
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			k, ok := pub.(*ecdsa.PublicKey)
			r.Signature = ok && ecdsa.VerifyASN1(k, digest[:], b.Signature)
		}
	}
	r.Valid = r.Content && r.Previous && r.Batch && r.Signature
	return r, nil
}
