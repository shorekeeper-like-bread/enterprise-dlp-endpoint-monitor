package admin

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	aroundIncident = 30 * time.Minute
	timelineRows   = 2000
	evidenceRows   = 20_000
)

type incidentView struct {
	ID           uuid.UUID  `json:"id"`
	DeviceID     uuid.UUID  `json:"device_id"`
	Hostname     string     `json:"hostname"`
	OwnerName    *string    `json:"owner_name"`
	OpenedAt     time.Time  `json:"opened_at"`
	MaxScore     int16      `json:"max_score"`
	RuleIDs      []string   `json:"rule_ids"`
	Summary      string     `json:"summary"`
	Status       string     `json:"status"`
	AssigneeID   *uuid.UUID `json:"assignee_id"`
	AssigneeName *string    `json:"assignee_name"`
	Resolution   *string    `json:"resolution"`
}

func viewIncident(i db.GetIncidentRow) incidentView {
	return incidentView{
		i.ID, i.DeviceID, i.Hostname, i.OwnerName, i.OpenedAt, i.MaxScore, i.RuleIds, i.Summary, i.Status, i.AssigneeID, i.AssigneeName, i.Resolution,
	}
}

func (s *Server) listIncidents(r *request) (any, *Action, error) {
	v := r.URL.Query()
	p := db.ListIncidentsParams{OnlyOpen: v.Get("status") != "all", BeforeAt: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), BeforeID: uuid.Max, MaxRows: pageSize}
	if d := v.Get("device_id"); d != "" {
		id, err := uuid.Parse(d)
		if err != nil {
			return nil, nil, invalid("device_id phải là UUID.")
		}
		p.DeviceID = &id
	}
	if c := v.Get("cursor"); c != "" {
		at, err := parseCursor(c)
		if err != nil {
			return nil, nil, err
		}
		p.BeforeAt, p.BeforeID = at.ReceivedAt, at.DeviceID
	}
	rows, err := r.q.ListIncidents(r.Context(), p)
	if err != nil {
		return nil, nil, err
	}
	next := ""
	if len(rows) == pageSize {
		last := rows[len(rows)-1]
		next = cursorOf(db.AuditLog{ReceivedAt: last.OpenedAt, DeviceID: last.ID})
	}
	return map[string]any{"items": jsonList(rows, func(i db.ListIncidentsRow) incidentView { return viewIncident(db.GetIncidentRow(i)) }), "next_cursor": next}, nil, nil
}

func (s *Server) incident(r *request) (db.GetIncidentRow, error) {
	id, err := pathID(r)
	if err != nil {
		return db.GetIncidentRow{}, err
	}
	i, err := r.q.GetIncident(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, errNotFound
	}
	return i, err
}

func (s *Server) getIncident(r *request) (any, *Action, error) {
	i, err := s.incident(r)
	if err != nil {
		return nil, nil, err
	}
	notes, err := r.q.ListIncidentNotes(r.Context(), i.ID)
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{
		"incident": viewIncident(i),
		"notes": jsonList(notes, func(n db.ListIncidentNotesRow) map[string]any {
			return map[string]any{"id": n.ID, "author": n.Author, "body": n.Body, "created_at": n.CreatedAt}
		}),
	}, &Action{Name: "incident.view", TargetType: "incident", TargetID: i.ID.String()}, nil
}

func (s *Server) patchIncident(r *request) (any, *Action, error) {
	i, err := s.incident(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Status     *string    `json:"status"`
		AssigneeID *uuid.UUID `json:"assignee_id"`
		Resolution *string    `json:"resolution"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why := ""
	if body.Resolution != nil {
		if why, err = reason(*body.Resolution); err != nil {
			return nil, nil, err
		}
		body.Resolution = &why
	}
	if body.Status != nil {
		if !slices.Contains([]string{"open", "investigating", "confirmed", "false_positive", "closed"}, *body.Status) {
			return nil, nil, invalid("Trạng thái sự cố không hợp lệ.")
		}
		if *body.Status != "open" && *body.Status != "investigating" && body.Resolution == nil && i.Resolution == nil {
			return nil, nil, invalid("Cần ghi kết luận khi đóng sự cố.")
		}
	}
	if body.AssigneeID != nil {
		admins, err := r.q.ListAdmins(r.Context())
		if err != nil {
			return nil, nil, err
		}
		if !slices.ContainsFunc(admins, func(a db.ListAdminsRow) bool {
			return a.ID == *body.AssigneeID && a.AdminRole != nil && (*a.AdminRole == owner || slices.Contains(webViewers, *a.AdminRole))
		}) {
			return nil, nil, invalid("Chỉ giao được cho analyst hoặc responder.")
		}
	}
	if _, err := r.q.UpdateIncident(r.Context(), db.UpdateIncidentParams{ID: i.ID, Status: body.Status, AssigneeID: body.AssigneeID, Resolution: body.Resolution}); err != nil {
		return nil, nil, err
	}
	name := "incident.update"
	if body.Status != nil {
		name = "incident." + *body.Status
	}
	return nil, &Action{Name: name, TargetType: "incident", TargetID: i.ID.String(), Reason: why}, nil
}

func (s *Server) addNote(r *request) (any, *Action, error) {
	i, err := s.incident(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Body string `json:"body"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	body.Body = strings.TrimSpace(body.Body)
	if n := utf8.RuneCountInString(body.Body); n < 1 || n > 5000 || strings.Contains(body.Body, "\x00") {
		return nil, nil, invalid("Ghi chú phải dài từ 1 tới 5000 ký tự.")
	}
	id := uuid.Must(uuid.NewV7())
	return map[string]any{"id": id}, &Action{Name: "incident.note", TargetType: "incident", TargetID: i.ID.String()},
		r.q.AddIncidentNote(r.Context(), db.AddIncidentNoteParams{ID: id, IncidentID: i.ID, AuthorID: r.who.UserID, Body: body.Body})
}

// around trả event của máy quanh lúc mở sự cố, cũ trước.
func (s *Server) around(r *request, i db.GetIncidentRow, limit int) ([]db.AuditRow, error) {
	rows, err := s.search(r, db.AuditFilter{
		Stream: chain.StreamSecurity, DeviceID: &i.DeviceID, From: i.OpenedAt.Add(-aroundIncident), To: i.OpenedAt.Add(aroundIncident), Limit: limit,
	})
	slices.Reverse(rows)
	return rows, err
}

func (s *Server) incidentTimeline(r *request) (any, *Action, error) {
	i, err := s.incident(r)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.around(r, i, timelineRows)
	return map[string]any{"items": jsonList(rows, viewEvent), "truncated": len(rows) == timelineRows},
		&Action{Name: "incident.timeline", TargetType: "incident", TargetID: i.ID.String()}, err
}

// evidence đóng gói đủ để người ngoài tự kiểm: byte gốc agent đã hash, chữ ký batch và khóa công khai của máy.
func (s *Server) evidence(r *request) (any, *Action, error) {
	i, err := s.incident(r)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.around(r, i, evidenceRows)
	if err != nil {
		return nil, nil, err
	}
	var events bytes.Buffer
	enc := json.NewEncoder(&events)
	var ids []uuid.UUID
	for _, a := range rows {
		if !slices.Contains(ids, a.BatchID) {
			ids = append(ids, a.BatchID)
		}
		enc.Encode(map[string]any{
			"stream": a.Stream, "seq": a.Seq, "event_id": a.EventID, "batch_id": a.BatchID, "received_at": a.ReceivedAt,
			"payload_base64": a.PayloadRaw, "prev_hash": fmt.Sprintf("%x", a.PrevHash), "event_hash": fmt.Sprintf("%x", a.EventHash),
		})
	}
	batches, err := r.q.ListBatchesByID(r.Context(), ids)
	if err != nil {
		return nil, nil, err
	}
	keys, err := r.q.ListDeviceKeys(r.Context(), i.DeviceID)
	if err != nil {
		return nil, nil, err
	}
	anchors, err := r.q.ListAnchorsSince(r.Context(), i.OpenedAt)
	if err != nil {
		return nil, nil, err
	}
	notes, err := r.q.ListIncidentNotes(r.Context(), i.ID)
	if err != nil {
		return nil, nil, err
	}
	var pems bytes.Buffer
	for _, k := range keys {
		pem.Encode(&pems, &pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Key-Id": chain.DeviceKeyID(k)}, Bytes: k})
	}
	indent := func(v any) []byte { b, _ := json.MarshalIndent(v, "", "  "); return b }
	parts := []struct {
		name string
		body []byte
	}{
		{"incident.json", indent(map[string]any{"incident": viewIncident(i), "notes": notes, "truncated": len(rows) == evidenceRows})},
		{"events.jsonl", events.Bytes()},
		{"batches.json", indent(jsonList(batches, func(b db.AuditBatch) map[string]any {
			return map[string]any{
				"id": b.ID, "device_id": b.DeviceID, "stream": b.Stream, "first_seq": b.FirstSeq, "last_seq": b.LastSeq,
				"head_hash": fmt.Sprintf("%x", b.HeadHash), "signature_base64": b.Signature, "key_id": b.KeyID, "received_at": b.ReceivedAt,
			}
		}))},
		{"device-keys.pem", pems.Bytes()},
		{"anchors.json", indent(jsonList(anchors, func(a db.ChainAnchor) map[string]any {
			return map[string]any{"anchored_at": a.AnchoredAt, "merkle_root": fmt.Sprintf("%x", a.MerkleRoot), "leaf_count": a.LeafCount, "object_uri": a.ObjectUri}
		}))},
		{"README.txt", []byte(evidenceReadme)},
	}
	var out, sums bytes.Buffer
	z := zip.NewWriter(&out)
	add := func(name string, body []byte) error {
		w, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now().UTC()})
		if err == nil {
			_, err = w.Write(body)
		}
		return err
	}
	for _, p := range parts {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(p.body), p.name)
		if err := add(p.name, p.body); err != nil {
			return nil, nil, err
		}
	}
	if err := errors.Join(add("SHA256SUMS", sums.Bytes()), z.Close()); err != nil {
		return nil, nil, err
	}
	return file{"application/zip", "bang-chung-" + i.ID.String() + ".zip", out.Bytes()},
		&Action{Name: "incident.export", TargetType: "incident", TargetID: i.ID.String(), Reason: fmt.Sprintf("SHA-256 của gói: %x", sha256.Sum256(out.Bytes()))}, nil
}

const evidenceReadme = `Gói bằng chứng của DLP server.

events.jsonl     Mỗi dòng một event. payload_base64 là đúng các byte máy trạm đã hash.
batches.json     Chữ ký ECDSA P-256 của máy trạm cho từng batch.
device-keys.pem  Khóa công khai của máy trạm.
anchors.json     Biên nhận neo ra kho WORM, rỗng nếu chưa bật neo.
SHA256SUMS       Hash từng file trong gói.

Cách kiểm:
  event_hash = SHA256("dlp-event-v1\n" || prev_hash || SHA256(payload)), hash ở dạng 32 byte.
  Event cuối của batch có event_hash = head_hash.
  Chữ ký (DER, SHA-256) ký trên chuỗi "dlp-batch-v1\n<device_id>\n<stream>\n<first_seq>\n<last_seq>\n<head_hash hex>".
`

func (s *Server) listAdminNames(r *request) (any, *Action, error) {
	rows, err := r.q.ListAdmins(r.Context())
	return map[string]any{"items": jsonList(rows, func(a db.ListAdminsRow) map[string]any {
		return map[string]any{"id": a.ID, "display_name": a.DisplayName, "role": a.AdminRole}
	})}, nil, err
}

// --- Khóa nhiều máy cần người thứ hai ---

const (
	locksBeforeApproval = 5 // máy thứ 5 trong một giờ cần người duyệt
	approvalTTL         = time.Hour
)

var errApproval = &apiError{403, "approval_required", "Bạn đã khóa 4 máy trong một giờ qua. Từ máy thứ 5 cần một responder khác duyệt ở trang Thiết bị."}

func (s *Server) checkApproval(r *request, device uuid.UUID) error {
	if err := r.q.SerializeActor(r.Context(), r.who.UserID.String()); err != nil {
		return err
	}
	n, err := r.q.CountOtherLockedDevices(r.Context(), db.CountOtherLockedDevicesParams{Actor: r.who.UserID, DeviceID: device})
	if err != nil || n+1 < locksBeforeApproval {
		return err
	}
	ok, err := r.q.HasLockApproval(r.Context(), r.who.UserID)
	if err == nil && !ok {
		return errApproval
	}
	return err
}

func (s *Server) approveLocks(r *request) (any, *Action, error) {
	var body struct {
		RequestedFor uuid.UUID `json:"requested_for"`
		Reason       string    `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	if body.RequestedFor == r.who.UserID {
		return nil, nil, invalid("Không tự duyệt cho mình được.")
	}
	expires := time.Now().Add(approvalTTL)
	err = r.q.CreateLockApproval(r.Context(), db.CreateLockApprovalParams{
		ID: uuid.Must(uuid.NewV7()), RequestedFor: body.RequestedFor, ApprovedBy: r.who.UserID, Reason: why, ExpiresAt: expires,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "lock_approvals_requested_for_fkey" {
		return nil, nil, invalid("Người được duyệt không tồn tại.")
	}
	return map[string]any{"expires_at": expires}, &Action{Name: "lock.approve_bulk", TargetType: "user", TargetID: body.RequestedFor.String(), Reason: why}, err
}

func (s *Server) deviceLocks(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	rows, err := r.q.ListDeviceLocks(r.Context(), id)
	return map[string]any{"items": jsonList(rows, func(c db.ListDeviceLocksRow) lockView {
		v := viewLock(db.LockCommand{
			ID: c.ID, DeviceID: c.DeviceID, CommandSeq: c.CommandSeq, Action: c.Action, LockID: c.LockID, State: c.State, Origin: c.Origin, Reason: c.Reason,
			RequestedBy: c.RequestedBy, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, DeliveredAt: c.DeliveredAt, AckedAt: c.AckedAt, Ack: c.Ack,
		})
		v.RequestedByName = c.RequestedByName
		return v
	})}, nil, err
}

func (s *Server) recoveryCode(r *request) (any, *Action, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, nil, err
	}
	var body struct {
		Challenge string `json:"challenge"`
		Reason    string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, nil, err
	}
	why, err := reason(body.Reason)
	if err != nil {
		return nil, nil, err
	}
	challenge, err := chain.NormalizeChallenge(body.Challenge)
	if err != nil {
		return nil, nil, invalid("Mã thử thách phải gồm 8 ký tự như trên màn hình khóa.")
	}
	if _, err := r.q.GetDevice(r.Context(), id); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNotFound
	} else if err != nil {
		return nil, nil, err
	}
	key, err := chain.RecoveryKey(s.master, id.String())
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256([]byte(challenge))
	return map[string]any{"code": chain.UnlockCode(key, id.String(), challenge)},
		&Action{Name: "device.recovery_code", TargetType: "device", TargetID: id.String(), Reason: why},
		r.q.CreateRecoveryIssue(r.Context(), db.CreateRecoveryIssueParams{ID: uuid.Must(uuid.NewV7()), DeviceID: id, ChallengeSha256: sum[:], IssuedBy: r.who.UserID, Reason: why})
}
