package admin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"congty.vn/dlp/server/internal/live"
	"congty.vn/dlp/server/internal/store/db"
)

const (
	wsRecheck  = 20 * time.Second // phiên bị khóa thì ngắt trong khoảng này
	wsTimeout  = 10 * time.Second
	fleetEvery = time.Second
	// Lưới thiết bị có tên ứng dụng đang dùng, chỉ vai trò được xem live mới nhận.
	topicFleetLive = "fleet+app"
	// Nối sau hai topic trên, kèm tên phòng ban: phần của lưới mà người bị giới hạn được thấy.
	ofDepartment = "@"
)

type wsRequest struct {
	Type  string `json:"type"` // subscribe, unsubscribe
	Topic string `json:"topic"`
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	who, err := s.session(r)
	if err != nil {
		writeJSON(w, 401, map[string]any{"error": errUnauthenticated})
		return
	}
	// Accept so Origin với Host; trình duyệt luôn gửi Origin nên thiếu nó thì từ chối.
	if r.Header.Get("Origin") == "" {
		writeJSON(w, 403, map[string]any{"error": errCSRF})
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(1024)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	sub := s.hub.Join()
	defer s.hub.Leave(sub)

	replies := make(chan live.Message, 16)
	go func() {
		defer cancel()
		for {
			_, raw, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m wsRequest
			if json.Unmarshal(raw, &m) != nil {
				return
			}
			reply := live.Message{Topic: m.Topic, Type: "subscribed"}
			switch m.Type {
			case "subscribe":
				err := s.allowTopic(ctx, who, m.Topic, r)
				if err != nil {
					var api *apiError
					if !errors.As(err, &api) {
						slog.Error("đăng ký live", "err", err)
						api = &apiError{Code: "internal", Message: "Lỗi máy chủ."}
					}
					reply.Type, reply.Data = "error", api
				} else {
					for _, t := range innerTopics(who, m.Topic) {
						s.hub.Subscribe(sub, t)
					}
				}
			case "unsubscribe":
				for _, t := range innerTopics(who, m.Topic) {
					s.hub.Unsubscribe(sub, t)
				}
				continue
			default:
				return
			}
			select {
			case replies <- reply:
			case <-ctx.Done():
				return
			}
		}
	}()

	send := func(m live.Message) bool {
		if strings.HasPrefix(m.Topic, live.TopicFleet) {
			m.Topic = live.TopicFleet
		}
		raw, err := json.Marshal(m)
		if err != nil {
			slog.Error("mã hóa tin live", "err", err)
			return true
		}
		wctx, done := context.WithTimeout(ctx, wsTimeout)
		defer done()
		return c.Write(wctx, websocket.MessageText, raw) == nil
	}
	recheck := time.NewTicker(wsRecheck)
	defer recheck.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case m := <-replies:
			if !send(m) {
				return
			}
		case m, ok := <-sub.C:
			if !ok {
				c.Close(websocket.StatusTryAgainLater, "tải lại")
				return
			}
			if !send(m) {
				return
			}
		case <-recheck.C:
			now, err := s.session(r)
			if err != nil || !now.same(who) {
				c.Close(websocket.StatusPolicyViolation, "phiên đã hết hạn")
				return
			}
			pctx, done := context.WithTimeout(ctx, wsTimeout)
			err = c.Ping(pctx)
			done()
			if err != nil {
				return
			}
		}
	}
}

func innerTopics(who session, topic string) []string {
	if topic != live.TopicFleet {
		return []string{topic}
	}
	if who.can(investigators) {
		topic = topicFleetLive
	}
	if !who.scoped() {
		return []string{topic}
	}
	return jsonList(who.Departments, func(d string) string { return topic + ofDepartment + d })
}

func (s *Server) allowTopic(ctx context.Context, who session, topic string, r *http.Request) error {
	if topic == live.TopicFleet {
		return nil
	}
	kind, raw, _ := strings.Cut(topic, ":")
	id, err := uuid.Parse(raw)
	if err != nil || id.String() != raw || (kind != "device" && kind != "lock") {
		return errNotFound
	}
	if !who.can(investigators) {
		slog.Warn("từ chối quyền", "user", who.UserID, "role", who.Role, "topic", topic)
		return errForbidden
	}
	if kind == "lock" && !who.scoped() {
		return nil
	}
	return s.tx(ctx, who, func(q *db.Queries) error {
		if kind == "lock" {
			if _, err := q.GetLockCommand(ctx, id); err != nil {
				return errNotFound
			}
			return nil
		}
		if _, err := q.GetDevice(ctx, id); err != nil {
			return errNotFound
		}
		return Record(ctx, q, Action{ActorID: who.UserID, Name: "device.view_live", TargetType: "device", TargetID: raw, SourceIP: sourceIP(r)})
	})
}

// Run đẩy thay đổi của lưới thiết bị mỗi giây một lần, gộp nhiều nhịp heartbeat vào một tin.
func (s *Server) Run(ctx context.Context) {
	tick := time.NewTicker(fleetEvery)
	defer tick.Stop()
	q := db.New(s.pool)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		ids := s.hub.TakeChanged()
		if len(ids) == 0 || !s.hub.WatchedPrefix(live.TopicFleet) {
			continue
		}
		rows, err := q.ListFleet(ctx, db.ListFleetParams{Ids: ids, MaxRows: int32(len(ids))})
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("đọc thay đổi thiết bị", "err", err)
			}
			continue
		}
		s.publishFleet("", rows)
		departments := map[string][]db.ListFleetRow{}
		for _, row := range rows {
			if d := row.Device.Department; d != nil {
				departments[*d] = append(departments[*d], row)
			}
		}
		for d, rows := range departments {
			s.publishFleet(ofDepartment+d, rows)
		}
	}
}

func (s *Server) publishFleet(suffix string, rows []db.ListFleetRow) {
	for topic, withApp := range map[string]bool{live.TopicFleet: false, topicFleetLive: true} {
		if s.hub.Watched(topic + suffix) {
			s.hub.Publish(live.Message{Topic: topic + suffix, Type: "devices", Data: viewFleet(rows, withApp)})
		}
	}
}

// StoredEvents báo event vừa ghi cho trang chi tiết máy. Nhật ký web không đi đường này vì cần lý do truy cập.
func (s *Server) StoredEvents(device uuid.UUID, stream string, rows []db.InsertAuditLogsParams) {
	topic := live.DeviceTopic(device)
	if stream != "SECURITY" || !s.hub.Watched(topic) {
		return
	}
	s.hub.Publish(live.Message{Topic: topic, Type: "events", Data: jsonList(rows[max(0, len(rows)-200):], viewStored)})
}

func (s *Server) CommandChanged(device, command uuid.UUID) {
	s.hub.DeviceChanged(device)
	s.hub.Publish(live.Message{Topic: live.DeviceTopic(device), Type: "changed"})
	if command != uuid.Nil {
		s.hub.Publish(live.Message{Topic: live.LockTopic(command), Type: "changed"})
	}
}
