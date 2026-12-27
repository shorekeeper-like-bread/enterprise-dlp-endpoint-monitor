// Package event tách các cột tra cứu từ payload gốc. Hàm Parse phải tất định: verify-chain chạy lại
// nó để phát hiện cột bị sửa trong khi payload_raw còn nguyên.
package event

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"congty.vn/dlp/server/internal/chain"
)

const maxSearchText = 1000

var (
	severities = []string{"INFO", "WARNING", "HIGH", "CRITICAL"}
	categories = []string{"GIT", "FILE", "USB", "WEB_UPLOAD", "NETWORK", "CLIPBOARD", "PROCESS", "LOCK_ACTION", "AGENT", "SYSTEM_CHANGE", "WEB_ACCESS"}
)

type Columns struct {
	EventID    uuid.UUID
	UserID     *uuid.UUID
	OccurredAt time.Time
	EventType  string
	Category   string
	Severity   int16
	RiskScore  int16
	RuleIDs    []string
	IncidentID *uuid.UUID
	SearchText string
	Details    []byte
}

type payload struct {
	EventID    uuid.UUID      `json:"event_id"`
	DeviceID   string         `json:"device_id"`
	UserID     *uuid.UUID     `json:"user_id"`
	Stream     string         `json:"stream"`
	Seq        uint64         `json:"seq"`
	OccurredAt time.Time      `json:"occurred_at"`
	EventType  string         `json:"event_type"`
	Category   string         `json:"category"`
	Severity   string         `json:"severity"`
	RiskScore  int16          `json:"risk_score"`
	IncidentID *uuid.UUID     `json:"incident_id"`
	Details    map[string]any `json:"details"`
	Rules      []struct {
		RuleID string `json:"rule_id"`
	} `json:"rules"`
}

// Parse không bao giờ lỗi: một event hỏng mà bị từ chối sẽ kẹt mãi trong spool của agent và chặn
// mọi event sau nó. Event hỏng vẫn được lưu, đánh dấu details.malformed.
// bound = false khi payload khai danh tính khác với phong bì chứa nó.
func Parse(raw []byte, deviceID uuid.UUID, stream string, seq uint64, receivedAt time.Time) (c Columns, bound bool) {
	var p payload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	reason := ""
	if err := dec.Decode(&p); err != nil {
		reason = "json"
	} else if p.DeviceID != deviceID.String() || p.Stream != stream || p.Seq != seq {
		reason = "identity"
	}
	bound = reason != "identity"
	sev := slices.Index(severities, p.Severity)
	switch {
	case reason != "":
	case sev < 0:
		reason = "severity"
	case !slices.Contains(categories, p.Category) || (p.Category == "WEB_ACCESS") != (stream == chain.StreamWeb):
		reason = "category"
	case p.RiskScore < 0 || p.RiskScore > 100:
		reason = "risk_score"
	case p.OccurredAt.Year() < 2000 || p.OccurredAt.Year() > 9999:
		reason = "occurred_at"
	case p.EventID == uuid.Nil || p.EventType == "":
		reason = "event_id"
	}
	if reason != "" {
		return placeholder(raw, stream, receivedAt, map[string]any{"malformed": reason}), bound
	}
	c = Columns{
		EventID: p.EventID, UserID: p.UserID, OccurredAt: p.OccurredAt, EventType: clean(p.EventType), Category: p.Category,
		Severity: int16(sev), RiskScore: p.RiskScore, RuleIDs: make([]string, len(p.Rules)), IncidentID: p.IncidentID,
	}
	for i, r := range p.Rules {
		c.RuleIDs[i] = clean(r.RuleID)
	}
	if p.Details == nil {
		p.Details = map[string]any{}
	}
	var text []string
	details := walk(p.Details, "", &text)
	c.Details, _ = json.Marshal(details)
	c.SearchText = truncate(strings.Join(text, " "))
	return c, true
}

// Tombstone là dòng thay cho event agent đã phải bỏ khi spool đầy.
func Tombstone(payloadSHA []byte, stream string, receivedAt time.Time) Columns {
	return placeholder(payloadSHA, stream, receivedAt, map[string]any{"tombstone": true, "payload_sha256": hex.EncodeToString(payloadSHA)})
}

func placeholder(seed []byte, stream string, at time.Time, details map[string]any) Columns {
	c := Columns{
		EventID: uuid.NewSHA1(uuid.NameSpaceOID, seed), OccurredAt: at, EventType: "agent.unreadable_event",
		Category: "AGENT", RuleIDs: []string{},
	}
	if stream == chain.StreamWeb {
		c.Category = "WEB_ACCESS"
	}
	c.Details, _ = json.Marshal(details)
	return c
}

// walk bỏ ký tự NUL (PostgreSQL không lưu được) và gom chuỗi để tìm kiếm theo thứ tự khóa cố định.
func walk(v any, key string, text *[]string) any {
	switch v := v.(type) {
	case string:
		v = clean(v)
		if !strings.Contains(key, "sha256") {
			*text = append(*text, v)
		}
		return v
	case json.Number:
		// Số thực quá lớn làm hỏng cột jsonb; đặc tả chỉ cho số nguyên.
		if _, err := v.Int64(); err != nil {
			return v.String()
		}
	case []any:
		for i := range v {
			v[i] = walk(v[i], key, text)
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out[clean(k)] = walk(v[k], k, text)
		}
		return out
	}
	return v
}

func clean(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }

func truncate(s string) string {
	if len(s) <= maxSearchText {
		return s
	}
	return strings.ToValidUTF8(s[:maxSearchText], "")
}
