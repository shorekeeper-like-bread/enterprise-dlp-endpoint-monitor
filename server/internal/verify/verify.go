// Package verify tính lại toàn bộ chuỗi hash trong DB và chỉ ra đúng dòng bị sửa.
package verify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/adminlog"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/event"
	"congty.vn/dlp/server/internal/store/db"
)

// Workers là số luồng khi có người ngồi chờ kết quả.
const Workers = 8

type Problem struct {
	DeviceID string `json:"device_id"`
	Stream   string `json:"stream"`
	Seq      int64  `json:"seq"`
	Kind     string `json:"kind"`
}

type Report struct {
	Chains       int       `json:"chains"`
	Events       int64     `json:"events"`
	Tombstones   int64     `json:"tombstones"`
	Batches      int       `json:"batches"`
	Gaps         int       `json:"gaps_from_restore"` // đoạn mất do khôi phục DB, đã khai báo
	AdminActions int64     `json:"admin_actions"`
	Problems     []Problem `json:"problems"`
}

func All(ctx context.Context, pool *pgxpool.Pool, workers int) (Report, error) {
	r := Report{Problems: []Problem{}}
	readOnly := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	// Mọi worker dùng chung một snapshot để log đang đổ vào không gây báo động giả.
	err := pgx.BeginTxFunc(ctx, pool, readOnly, func(tx pgx.Tx) error {
		q := db.New(tx)
		chains, err := q.ListChains(ctx)
		if err != nil {
			return err
		}
		var snapshot string
		if err := tx.QueryRow(ctx, "SELECT pg_export_snapshot()").Scan(&snapshot); err != nil {
			return err
		}
		work := make(chan db.ListChainsRow, len(chains))
		for _, c := range chains {
			work <- c
		}
		close(work)
		parts, errs := make([]Report, workers), make([]error, workers)
		var wg sync.WaitGroup
		for i := range workers {
			wg.Go(func() {
				errs[i] = pgx.BeginTxFunc(ctx, pool, readOnly, func(tx pgx.Tx) error {
					// Tên snapshot do PostgreSQL sinh, SET không nhận tham số.
					if _, err := tx.Exec(ctx, "SET TRANSACTION SNAPSHOT '"+snapshot+"'"); err != nil {
						return err
					}
					for c := range work {
						if err := parts[i].device(ctx, tx, db.New(tx), c); err != nil {
							return err
						}
					}
					return nil
				})
			})
		}
		wg.Wait()
		for _, p := range parts {
			r.Chains += p.Chains
			r.Events += p.Events
			r.Tombstones += p.Tombstones
			r.Batches += p.Batches
			r.Gaps += p.Gaps
			r.Problems = append(r.Problems, p.Problems...)
		}
		slices.SortStableFunc(r.Problems, func(a, b Problem) int {
			return cmp.Or(cmp.Compare(a.DeviceID, b.DeviceID), cmp.Compare(a.Stream, b.Stream), cmp.Compare(a.Seq, b.Seq))
		})
		return errors.Join(append(errs, r.admin(ctx, q))...)
	})
	return r, err
}

func (r *Report) device(ctx context.Context, tx pgx.Tx, q *db.Queries, c db.ListChainsRow) error {
	r.Chains++
	report := func(seq int64, kind string) {
		r.Problems = append(r.Problems, Problem{c.DeviceID.String(), c.Stream, seq, kind})
	}
	batches, err := q.ListBatches(ctx, db.ListBatchesParams{DeviceID: c.DeviceID, Stream: c.Stream})
	if err != nil {
		return err
	}
	r.Batches += len(batches)
	gaps, err := q.ListChainGaps(ctx, db.ListChainGapsParams{DeviceID: c.DeviceID, Stream: c.Stream})
	if err != nil {
		return err
	}
	heads := map[int64][]byte{}
	for _, b := range batches {
		heads[b.LastSeq] = b.HeadHash
	}

	rows, err := tx.Query(ctx, `SELECT * FROM audit_logs WHERE stream = $1 AND device_id = $2 ORDER BY seq`, c.Stream, c.DeviceID)
	if err != nil {
		return err
	}
	defer rows.Close()
	prev, last := chain.Genesis(c.DeviceID.String(), c.Stream), int64(0)
	first := true
	for rows.Next() {
		row, err := pgx.RowToStructByName[db.AuditLog](rows)
		if err != nil {
			return err
		}
		if first && row.Seq > 1 {
			// Phân vùng cũ đã hết hạn lưu: nối tiếp từ batch cuối cùng của phần đã xóa, nếu còn.
			prev, last = heads[row.Seq-1], row.Seq-1
			if prev == nil {
				prev = row.PrevHash
			}
		}
		first = false
		r.Events++
		switch {
		case row.Seq == last:
			report(row.Seq, "trùng seq")
			continue
		case row.Seq != last+1:
			if slices.ContainsFunc(gaps, func(g db.AuditGap) bool { return g.FromSeq == last+1 && g.ToSeq == row.Seq-1 }) {
				r.Gaps++
			} else {
				report(last+1, "thiếu event")
			}
			prev = row.PrevHash
		case !bytes.Equal(row.PrevHash, prev):
			report(row.Seq, "prev_hash bị sửa")
		}
		payloadHash := chain.PayloadHash(row.PayloadRaw)
		var want event.Columns
		if len(row.PayloadRaw) == 0 {
			r.Tombstones++
			payloadHash = tombstoneHash(row.Details)
			want = event.Tombstone(payloadHash, c.Stream, row.ReceivedAt)
		} else {
			want, _ = event.Parse(row.PayloadRaw, c.DeviceID, c.Stream, uint64(row.Seq), row.ReceivedAt)
		}
		if !bytes.Equal(chain.EventHash(prev, payloadHash), row.EventHash) {
			report(row.Seq, "nội dung hoặc hash bị sửa")
		} else if !matches(row, want) {
			report(row.Seq, "cột tra cứu bị sửa")
		}
		if h := heads[row.Seq]; h != nil && !bytes.Equal(h, row.EventHash) {
			report(row.Seq, "hash không khớp batch thiết bị đã ký")
		}
		prev, last = row.EventHash, row.Seq
	}
	if err := rows.Err(); err != nil {
		return err
	}
	switch {
	case !first && last != c.LastSeq:
		report(last+1, "thiếu event cuối chuỗi")
	case !first && !bytes.Equal(prev, c.HeadHash):
		report(last, "đầu chuỗi bị sửa")
	case first && c.LastSeq > 0 && heads[c.LastSeq] == nil:
		report(c.LastSeq, "mất cả log lẫn batch")
	}
	return r.signatures(ctx, q, c, batches, report)
}

func (r *Report) signatures(ctx context.Context, q *db.Queries, c db.ListChainsRow, batches []db.AuditBatch, report func(int64, string)) error {
	spkis, err := q.ListDeviceKeys(ctx, c.DeviceID)
	if err != nil {
		return err
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, der := range spkis {
		if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
			if k, ok := pub.(*ecdsa.PublicKey); ok {
				keys[chain.DeviceKeyID(der)] = k
			}
		}
	}
	for _, b := range batches {
		digest := sha256.Sum256(chain.BatchMessage(c.DeviceID.String(), c.Stream, uint64(b.FirstSeq), uint64(b.LastSeq), b.HeadHash))
		if k := keys[b.KeyID]; k == nil || !ecdsa.VerifyASN1(k, digest[:], b.Signature) {
			report(b.LastSeq, "chữ ký batch sai")
		}
	}
	return nil
}

func (r *Report) admin(ctx context.Context, q *db.Queries) error {
	prev, last := chain.AdminGenesis(), int64(0)
	for {
		rows, err := q.WalkAdminActions(ctx, last)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		for _, a := range rows {
			r.AdminActions++
			kind := ""
			if a.ID != last+1 {
				kind = "thiếu dòng nhật ký quản trị"
			} else if !bytes.Equal(a.PrevHash, prev) || !bytes.Equal(chain.AdminHash(prev, a.PayloadRaw), a.RowHash) {
				kind = "nhật ký quản trị bị sửa"
			} else if !adminlog.Matches(a) {
				kind = "cột nhật ký quản trị bị sửa"
			}
			if kind != "" {
				r.Problems = append(r.Problems, Problem{Stream: "ADMIN", Seq: a.ID, Kind: kind})
			}
			prev, last = a.RowHash, a.ID
		}
	}
}

func matches(l db.AuditLog, c event.Columns) bool {
	var got, want any
	if json.Unmarshal(l.Details, &got) != nil || json.Unmarshal(c.Details, &want) != nil {
		return false
	}
	return l.EventID == c.EventID && same(l.UserID, c.UserID) && same(l.IncidentID, c.IncidentID) &&
		l.OccurredAt.Equal(c.OccurredAt) && l.EventType == c.EventType && l.Category == c.Category &&
		l.Severity == c.Severity && l.RiskScore == c.RiskScore && slices.Equal(l.RuleIds, c.RuleIDs) &&
		l.SearchText == c.SearchText && reflect.DeepEqual(got, want)
}

func same(a, b *uuid.UUID) bool { return a == b || (a != nil && b != nil && *a == *b) }

func tombstoneHash(details []byte) []byte {
	var d struct {
		SHA string `json:"payload_sha256"`
	}
	json.Unmarshal(details, &d)
	h, _ := hex.DecodeString(d.SHA)
	return h
}
