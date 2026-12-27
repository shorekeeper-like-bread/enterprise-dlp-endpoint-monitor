// Package anchor neo hash cuối của mọi chuỗi log ra kho WORM và đối chiếu database với kho đó.
//
// Chữ ký của máy trạm chặn được việc bịa log, nhưng không chặn được chủ sở hữu database xóa phần đuôi hay
// viết lại nhật ký quản trị. Hash đã neo nằm ngoài tầm với của người đó nên lộ ra ngay.
package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"congty.vn/dlp/server/internal/store"
	"congty.vn/dlp/server/internal/store/db"
	"congty.vn/dlp/server/internal/verify"
	"congty.vn/dlp/server/internal/worm"
)

const (
	Every = 10 * time.Minute
	// overlap phủ những batch còn đang ghi dở lúc lần neo trước đọc DB.
	overlap  = 10 * time.Minute
	readers  = 16
	anchors  = "anchors/"
	restores = "restores/"
	schema   = "dlp.anchor.v1"
)

type Head struct {
	DeviceID uuid.UUID `json:"device_id"`
	Stream   string    `json:"stream"`
	LastSeq  int64     `json:"last_seq"`
	Hash     string    `json:"head_hash"`
}

type Object struct {
	Schema     string    `json:"schema"`
	AnchoredAt time.Time `json:"anchored_at"`
	Previous   string    `json:"previous_root"`
	AdminID    int64     `json:"admin_last_id"`
	AdminHash  string    `json:"admin_row_hash"`
	Heads      []Head    `json:"heads"`
	Root       string    `json:"merkle_root"`
}

// Restore là lời khai của người vận hành khi khôi phục DB; bản trong kho WORM không ai rút lại được.
type Restore struct {
	ID          uuid.UUID `json:"id"`
	RestoredAt  time.Time `json:"restored_at"`
	AcceptUntil time.Time `json:"accept_until"`
	AdminLastID int64     `json:"admin_last_id"`
	ActorID     uuid.UUID `json:"actor_id"`
	Reason      string    `json:"reason"`
}

func (o Object) root() string {
	leaves := make([][]byte, 0, len(o.Heads)+1)
	leaf := func(s string) {
		h := sha256.Sum256([]byte("\x00" + s))
		leaves = append(leaves, h[:])
	}
	leaf(fmt.Sprintf("dlp-anchor-v1\n%s\n%s\nadmin\n%d\n%s", o.AnchoredAt.UTC().Format(time.RFC3339Nano), o.Previous, o.AdminID, o.AdminHash))
	for _, h := range o.Heads {
		leaf(fmt.Sprintf("%s\n%s\n%d\n%s", h.DeviceID, h.Stream, h.LastSeq, h.Hash))
	}
	for len(leaves) > 1 {
		var up [][]byte
		for pair := range slices.Chunk(leaves, 2) {
			if len(pair) == 1 {
				up = append(up, pair[0])
				continue
			}
			h := sha256.Sum256(slices.Concat([]byte{1}, pair[0], pair[1]))
			up = append(up, h[:])
		}
		leaves = up
	}
	return hex.EncodeToString(leaves[0])
}

func name(prefix string, at time.Time, id string) string {
	at = at.UTC()
	return prefix + at.Format("2006/01/02/20060102T150405.000000Z-") + id + ".json"
}

// Run neo một lần. Khóa trong DB giữ cho nhiều bản server không neo chồng nhau.
func Run(ctx context.Context, pool *pgxpool.Pool, w worm.Store) error {
	return store.Tx(ctx, pool, func(q *db.Queries) error {
		if err := q.LockAnchor(ctx); err != nil {
			return err
		}
		o := Object{Schema: schema, AnchoredAt: time.Now().UTC().Truncate(time.Microsecond)}
		var since time.Time
		last, err := q.LastAnchor(ctx)
		if err == nil {
			o.Previous, since = hex.EncodeToString(last.MerkleRoot), last.AnchoredAt.Add(-overlap)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		heads, err := q.HeadsSince(ctx, since)
		if err != nil {
			return err
		}
		for _, h := range heads {
			o.Heads = append(o.Heads, Head{h.DeviceID, h.Stream, h.LastSeq, hex.EncodeToString(h.HeadHash)})
		}
		if a, err := q.LastAdminAction(ctx); err == nil {
			o.AdminID, o.AdminHash = a.ID, hex.EncodeToString(a.RowHash)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		o.Root = o.root()
		body, err := json.Marshal(o)
		if err != nil {
			return err
		}
		// Ghi kho trước: server chết giữa chừng thì thừa một object đúng, không bao giờ có biên nhận khống.
		uri, err := w.Put(ctx, name(anchors, o.AnchoredAt, o.Root[:16]), body)
		if err != nil {
			return fmt.Errorf("ghi kho WORM: %w", err)
		}
		root, _ := hex.DecodeString(o.Root)
		return q.InsertAnchor(ctx, db.InsertAnchorParams{AnchoredAt: o.AnchoredAt, MerkleRoot: root, LeafCount: int32(len(o.Heads) + 1), ObjectUri: uri})
	})
}

// DeclareRestore ghi nhận DB vừa được khôi phục từ bản sao lưu, ở cả DB và kho WORM.
func DeclareRestore(ctx context.Context, q *db.Queries, w worm.Store, r Restore) error {
	if a, err := q.LastAdminAction(ctx); err == nil {
		r.AdminLastID = a.ID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err := q.InsertRestore(ctx, db.InsertRestoreParams{
		ID: r.ID, RestoredAt: r.RestoredAt, AcceptUntil: r.AcceptUntil, AdminLastID: r.AdminLastID, ActorID: r.ActorID, Reason: r.Reason,
	}); err != nil || w == nil {
		return err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = w.Put(ctx, name(restores, r.RestoredAt, r.ID.String()), body)
	return err
}

type Report struct {
	Anchors  int              `json:"anchors"`
	Lost     int              `json:"lost_in_restore"` // hash đã neo nhưng mất cùng bản sao lưu, đã khai báo
	Restores []Restore        `json:"restores"`
	Problems []verify.Problem `json:"problems"`
}

// Verify đối chiếu DB với mọi object trong kho từ thời điểm since.
func Verify(ctx context.Context, q *db.Queries, w worm.Store, since time.Time) (Report, error) {
	r := Report{Restores: []Restore{}, Problems: []verify.Problem{}}
	// Vẫn đối chiếu bằng bản đầu; riêng việc có người động vào kho đã là một phát hiện.
	overwritten := func(e worm.Entry) {
		if e.Changed {
			r.Problems = append(r.Problems, verify.Problem{Stream: "WORM", Kind: "có người ghi đè hoặc xóa object trong kho WORM: " + e.Name})
		}
	}
	if err := load(ctx, w, restores, time.Time{}, func(e worm.Entry, body []byte) error {
		overwritten(e)
		var x Restore
		if err := json.Unmarshal(body, &x); err != nil {
			return err
		}
		r.Restores = append(r.Restores, x)
		return nil
	}); err != nil {
		return r, err
	}
	declared, err := q.ListRestores(ctx)
	if err != nil {
		return r, err
	}
	for _, d := range declared {
		if !slices.ContainsFunc(r.Restores, func(x Restore) bool { return x.ID == d.ID }) {
			r.Problems = append(r.Problems, verify.Problem{Stream: "WORM", Kind: "lần khôi phục DB " + d.ID.String() + " không có trong kho WORM"})
		}
	}
	gaps, err := q.ListGaps(ctx)
	if err != nil {
		return r, err
	}

	// Lấy biên nhận trước khi xem kho: lần neo diễn ra đúng lúc đang kiểm thì thừa object, không bị báo là thiếu.
	receipts, err := q.ListAnchorRoots(ctx, since)
	if err != nil {
		return r, err
	}
	var objects []Object
	seen := map[string]bool{}
	if err := load(ctx, w, anchors, since, func(e worm.Entry, body []byte) error {
		overwritten(e)
		var o Object
		if err := json.Unmarshal(body, &o); err != nil || o.Schema != schema || o.root() != o.Root {
			r.Problems = append(r.Problems, verify.Problem{Stream: "WORM", Kind: "object neo hỏng: " + e.Name})
			return nil
		}
		seen[o.Root] = true
		objects = append(objects, o)
		return nil
	}); err != nil {
		return r, err
	}
	r.Anchors = len(objects)
	for _, a := range receipts {
		if !seen[hex.EncodeToString(a.MerkleRoot)] {
			r.Problems = append(r.Problems, verify.Problem{Stream: "WORM", Kind: "kho WORM thiếu object " + a.ObjectUri})
		}
	}

	for _, o := range objects {
		// Neo làm trước một lần khôi phục đã khai báo thì được phép thiếu phần nằm sau bản sao lưu.
		later := func(ok func(Restore) bool) bool {
			return slices.ContainsFunc(r.Restores, func(x Restore) bool { return o.AnchoredAt.Before(x.RestoredAt) && ok(x) })
		}
		if o.AdminID > 0 {
			hash, err := q.GetAdminRowHash(ctx, o.AdminID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return r, err
			}
			if want, _ := hex.DecodeString(o.AdminHash); !bytes.Equal(hash, want) {
				if later(func(x Restore) bool { return o.AdminID > x.AdminLastID }) {
					r.Lost++
				} else {
					r.Problems = append(r.Problems, verify.Problem{Stream: "ADMIN", Seq: o.AdminID, Kind: "nhật ký quản trị khác với kho WORM"})
				}
			}
		}
		p := db.UnmatchedHeadsParams{}
		for _, h := range o.Heads {
			raw, _ := hex.DecodeString(h.Hash)
			p.Devices, p.Streams, p.Seqs, p.Heads = append(p.Devices, h.DeviceID), append(p.Streams, h.Stream), append(p.Seqs, h.LastSeq), append(p.Heads, raw)
		}
		missing, err := q.UnmatchedHeads(ctx, p)
		if err != nil {
			return r, err
		}
		for _, n := range missing {
			h := o.Heads[n-1]
			// Sau khi khôi phục, máy trạm có thể gửi lại cùng event nhưng chia batch khác.
			got, err := q.GetEventHash(ctx, db.GetEventHashParams{Stream: h.Stream, DeviceID: h.DeviceID, Seq: h.LastSeq})
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return r, err
			}
			if err == nil && hex.EncodeToString(got) == h.Hash {
				continue
			}
			lost := errors.Is(err, pgx.ErrNoRows) && later(func(x Restore) bool {
				i := slices.IndexFunc(gaps, func(g db.AuditGap) bool {
					return g.RestoreID == x.ID && g.DeviceID == h.DeviceID && g.Stream == h.Stream
				})
				// Máy chưa nối lại thì chưa có dòng audit_gaps; phần đuôi thiếu vẫn là do lần khôi phục này.
				return i < 0 || (gaps[i].FromSeq <= h.LastSeq && h.LastSeq <= gaps[i].ToSeq)
			})
			if lost {
				r.Lost++
				continue
			}
			r.Problems = append(r.Problems, verify.Problem{DeviceID: h.DeviceID.String(), Stream: h.Stream, Seq: h.LastSeq, Kind: "log khác với kho WORM"})
		}
	}
	return r, nil
}

// load đọc song song các object có tên từ ngày since trở đi, rồi xử lý theo thứ tự thời gian.
func load(ctx context.Context, w worm.Store, prefix string, since time.Time, each func(worm.Entry, []byte) error) error {
	entries, err := w.List(ctx, prefix)
	if err != nil {
		return err
	}
	from := prefix + since.UTC().Format("2006/01/02/20060102T150405")
	entries = slices.DeleteFunc(entries, func(e worm.Entry) bool { return !since.IsZero() && e.Name < from })
	for part := range slices.Chunk(entries, readers) {
		bodies, errs := make([][]byte, len(part)), make([]error, len(part))
		var wg sync.WaitGroup
		for i, e := range part {
			wg.Go(func() { bodies[i], errs[i] = w.Get(ctx, e) })
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return err
		}
		for i, e := range part {
			if err := each(e, bodies[i]); err != nil {
				return fmt.Errorf("%s: %w", e.Name, err)
			}
		}
	}
	return nil
}
