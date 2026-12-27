// Package live nhận heartbeat và giữ ảnh chụp mới nhất của từng máy.
package live

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"congty.vn/dlp/server/internal/agentauth"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/release"
	"congty.vn/dlp/server/internal/store/db"
)

// Agent gửi tối đa 1 gói/giây ở chế độ live; nhanh hơn thì bỏ, bản sau sẽ thay bản trước.
const minInterval = 800 * time.Millisecond

// Agent tự rời chế độ live khi hết TTL, nên mất kết nối cũng không kẹt ở chế độ gửi dày.
const (
	liveTTL     = 45 * time.Second
	liveRefresh = 15 * time.Second
)

// Quyền gỡ gửi xuống máy chỉ sống một giờ và được gửi lại khi chủ còn để bật: máy mất mạng đúng lúc chủ tắt thì
// quyền cũ vẫn tự hết.
const permitRenew = 15 * time.Minute

type Service struct {
	dlpv1.UnimplementedTelemetryServer
	Queries *db.Queries
	Hub     *Hub
	Signer  keyfile.Signer
}

func (s *Service) Stream(stream grpc.BidiStreamingServer[dlpv1.AgentTelemetry, dlpv1.TelemetryControl]) error {
	ctx := stream.Context()
	device := agentauth.From(ctx).DeviceID
	msgs, errs := agentauth.Receive(ctx, stream.Recv)
	wake, done := s.Hub.agent(device)
	defer done()
	refresh := time.NewTicker(liveRefresh)
	defer refresh.Stop()
	watching, edition := false, s.Hub.policyEdition()
	setLive := func() error {
		watched := s.Hub.Watched(DeviceTopic(device))
		if !watched && !watching {
			return nil
		}
		watching = watched
		mode := &dlpv1.SetLiveMode{}
		if watched {
			mode.TtlS = uint32(liveTTL.Seconds())
		}
		return stream.Send(&dlpv1.TelemetryControl{Msg: &dlpv1.TelemetryControl_SetLiveMode{SetLiveMode: mode}})
	}
	if err := setLive(); err != nil {
		return err
	}
	var permitted time.Time // lần gửi quyền gỡ gần nhất, rỗng là máy không có quyền
	sendPermit := func() error {
		token, err := s.permit(ctx, device)
		if err != nil {
			return err
		}
		if token == "" {
			permitted = time.Time{}
		} else {
			permitted = time.Now()
		}
		return stream.Send(&dlpv1.TelemetryControl{Msg: &dlpv1.TelemetryControl_UninstallPermit{UninstallPermit: &dlpv1.UninstallPermit{Token: token}}})
	}
	// Luôn gửi lúc nối, kể cả khi không cho gỡ: chủ có thể đã tắt khi máy đang mất mạng.
	if err := sendPermit(); err != nil {
		return err
	}
	var last time.Time
	for {
		select {
		case <-wake:
			if now := s.Hub.policyEdition(); now != edition {
				edition = now
				if err := stream.Send(&dlpv1.TelemetryControl{Msg: &dlpv1.TelemetryControl_PolicyChanged{PolicyChanged: &dlpv1.PolicyChanged{}}}); err != nil {
					return err
				}
			}
			if err := setLive(); err != nil {
				return err
			}
			if err := sendPermit(); err != nil {
				return err
			}
		case <-refresh.C:
			if err := setLive(); err != nil {
				return err
			}
			if !permitted.IsZero() && time.Since(permitted) > permitRenew {
				if err := sendPermit(); err != nil {
					return err
				}
			}
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errs:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case m := <-msgs:
			if m.Heartbeat == nil || time.Since(last) < minInterval {
				continue
			}
			last = time.Now()
			if err := s.save(ctx, device, m.Heartbeat); err != nil {
				return agentauth.Internal("lưu heartbeat", err)
			}
		}
	}
}

// permit trả token gỡ cho một máy, rỗng nếu chủ không cho gỡ.
func (s *Service) permit(ctx context.Context, device uuid.UUID) (string, error) {
	until, err := s.Queries.RemovableUntil(ctx, device)
	if err != nil {
		return "", agentauth.Internal("đọc quyền gỡ", err)
	}
	now := time.Now()
	if until == nil || !until.After(now) {
		return "", nil
	}
	end := now.Add(release.UninstallTTL)
	if until.Before(end) {
		end = *until
	}
	token, _, err := release.UninstallToken(s.Signer, device, end)
	if err != nil {
		return "", agentauth.Internal("ký quyền gỡ", err)
	}
	return token, nil
}

func (s *Service) save(ctx context.Context, device uuid.UUID, h *dlpv1.Heartbeat) error {
	var ip *netip.Addr
	if addr, err := netip.ParseAddr(h.InternalIp); err == nil {
		addr = addr.WithZone("")
		ip = &addr
	}
	if err := s.Queries.TouchDevice(ctx, db.TouchDeviceParams{
		ID: device, AgentVersion: text(h.AgentVersion), Capabilities: append([]string{}, h.Capabilities...), InternalIp: ip,
		RiskScore: int16(min(h.RiskScore, 100)), PolicyVersion: int64(h.PolicyVersion),
	}); err != nil {
		return err
	}
	foreground, processes := []byte("{}"), []json.RawMessage{}
	if h.Live != nil {
		if h.Live.Foreground != nil {
			foreground = encode(h.Live.Foreground)
		}
		for _, p := range h.Live.TopProcesses[:min(len(h.Live.TopProcesses), 20)] {
			processes = append(processes, encode(p))
		}
	}
	top, err := json.Marshal(processes)
	if err != nil {
		return err
	}
	if err := s.Queries.UpsertLiveTelemetry(ctx, db.UpsertLiveTelemetryParams{
		DeviceID: device, Foreground: foreground, TopProcesses: top, Health: encode(h.Health),
	}); err != nil {
		return err
	}
	s.Hub.DeviceChanged(device)
	if topic := DeviceTopic(device); s.Hub.Watched(topic) {
		s.Hub.Publish(Message{Topic: topic, Type: "telemetry", Data: Telemetry{
			ObservedAt: time.Now().UTC(), Live: h.Live.GetSessionState() != "", SessionState: h.Live.GetSessionState(), IdleS: h.Live.GetIdleS(),
			Foreground: foreground, TopProcesses: top, Health: encode(h.Health), PendingEvents: h.PendingEvents, RiskScore: h.RiskScore,
		}})
	}
	return nil
}

// Telemetry là một nhịp gửi tới trang chi tiết máy đang mở.
type Telemetry struct {
	ObservedAt    time.Time       `json:"observed_at"`
	Live          bool            `json:"live"` // false: agent chưa vào chế độ live, chỉ có heartbeat thường
	SessionState  string          `json:"session_state"`
	IdleS         uint32          `json:"idle_s"`
	Foreground    json.RawMessage `json:"foreground"`
	TopProcesses  json.RawMessage `json:"top_processes"`
	Health        json.RawMessage `json:"health"`
	PendingEvents uint64          `json:"pending_events"`
	RiskScore     uint32          `json:"risk_score"`
}

// encode trả JSON hợp lệ cho cột jsonb; PostgreSQL không nhận \u0000.
func encode(m proto.Message) []byte {
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
	if err != nil || bytes.Contains(raw, []byte(`\u0000`)) {
		return []byte("{}")
	}
	return raw
}

func text(s string) string { return strings.ReplaceAll(s, "\x00", "") }
