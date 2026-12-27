package app_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	"congty.vn/dlp/server/internal/app"
	"congty.vn/dlp/server/internal/chain"
	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store/db"
)

type fleetRow struct {
	ID             string
	Lost, Removed  bool
	RemovableUntil *time.Time `json:"removable_until"`
}

func (c *client) machine(id string) fleetRow {
	c.e.Helper()
	var page struct{ Items []fleetRow }
	c.must("GET", "/api/v1/devices", nil, &page, 200)
	for _, m := range page.Items {
		if m.ID == id {
			return m
		}
	}
	c.e.Fatalf("không thấy máy %s", id)
	return fleetRow{}
}

func TestUninstallSwitch(t *testing.T) {
	e := newEnv(t)
	own := e.managed()
	mine, other := own.installed("Backend", "an"), own.installed("Mobile", "ha")
	own.assign(mine.DeviceID, "an", "Backend")
	own.assign(other.DeviceID, "ha", "Mobile")
	route := func(id string) string { return "/api/v1/devices/" + id + "/uninstall-permission" }

	// permits nối telemetry như agent và trả hạn của từng quyền nhận được; rỗng là không được gỡ.
	permits := func(id *simagent.Identity, conn grpc.ClientConnInterface) <-chan time.Time {
		stream, err := dlpv1.NewTelemetryClient(conn).Stream(e.ctx)
		check(t, err)
		got := make(chan time.Time, 16)
		go func() {
			for {
				m, err := stream.Recv()
				if err != nil {
					return
				}
				p := m.GetUninstallPermit()
				if p == nil {
					continue
				}
				if p.Token == "" {
					got <- time.Time{}
					continue
				}
				var body struct {
					DeviceID  string `json:"device_id"`
					ExpiresAt int64  `json:"expires_at"`
				}
				raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(p.Token, ".")[0])
				if json.Unmarshal(raw, &body) != nil || body.DeviceID != id.DeviceID {
					t.Errorf("quyền gỡ của máy khác: %s", raw)
				}
				got <- time.Unix(body.ExpiresAt, 0)
			}
		}()
		return got
	}
	want := func(what string, from <-chan time.Time, allowed bool, within time.Duration) {
		t.Helper()
		select {
		case at := <-from:
			if at.IsZero() == allowed || allowed && time.Until(at) > within {
				t.Errorf("%s: quyền tới %v", what, at)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: máy không được báo", what)
		}
	}
	first, second := permits(mine, e.dial(mine)), permits(other, e.dial(other))
	want("lúc mới nối", first, false, 0)
	want("lúc mới nối", second, false, 0)

	own.must("POST", route(mine.DeviceID), nil, nil, 200)
	want("bật", first, true, time.Hour)
	if m := own.machine(mine.DeviceID); m.RemovableUntil == nil || time.Until(*m.RemovableUntil) > 24*time.Hour || time.Until(*m.RemovableUntil) < 23*time.Hour {
		t.Errorf("phải tự tắt sau 24 giờ: %v", m.RemovableUntil)
	}
	if own.machine(other.DeviceID).RemovableUntil != nil || len(second) != 0 {
		t.Error("bật cho một máy không được dính sang máy khác")
	}
	want("nối lại khi đang bật", permits(mine, e.dial(mine)), true, time.Hour)

	// Đăng nhập đã lâu: bật phải đăng nhập lại, tắt thì không, vì tắt chỉ làm máy an toàn hơn.
	_, err := e.owner.Exec(e.ctx, "UPDATE admin_sessions SET auth_time = auth_time - interval '1 hour'")
	check(t, err)
	if code := own.call("POST", route(mine.DeviceID), nil, nil); code != 403 {
		t.Errorf("bật khi đăng nhập đã lâu: %d", code)
	}
	again := permits(mine, e.dial(mine))
	want("nối lại", again, true, time.Hour)
	own.must("DELETE", route(mine.DeviceID), nil, nil, 204)
	want("tắt", again, false, 0)
	want("nối lại sau khi tắt", permits(mine, e.dial(mine)), false, 0)
	if own.machine(mine.DeviceID).RemovableUntil != nil {
		t.Error("đã tắt mà trang vẫn báo đang cho gỡ")
	}

	// Quyền gửi xuống máy không sống lâu hơn hạn của nút, và hết hạn thì thôi.
	until := func(in string) {
		_, err := e.owner.Exec(e.ctx, "UPDATE devices SET removable_until = now() + $1::text::interval WHERE id = $2", in, mine.DeviceID)
		check(t, err)
	}
	until("10 minutes")
	want("sắp hết hạn", permits(mine, e.dial(mine)), true, 10*time.Minute)
	until("-1 second")
	want("hết hạn", permits(mine, e.dial(mine)), false, 0)
	if own.machine(mine.DeviceID).RemovableUntil != nil {
		t.Error("hết hạn mà trang vẫn báo đang cho gỡ")
	}

	if e.actions("device.allow_uninstall") != 1 || e.actions("device.forbid_uninstall") != 1 {
		t.Error("mỗi lần bật, tắt phải có trong nhật ký quản trị")
	}
	if code := own.call("DELETE", route(uuid.NewString()), nil, nil); code != 404 {
		t.Errorf("máy không có thật: %d", code)
	}
}

func TestUninstalledMachineIsNotLost(t *testing.T) {
	e := newEnv(t)
	id, _ := e.device()
	c := e.login("policy_admin")
	seen := func(ago string) {
		_, err := e.owner.Exec(e.ctx, "UPDATE devices SET last_seen_at = now() - $1::text::interval", ago)
		check(t, err)
	}
	seen("20 minutes")
	if m := c.machine(id.DeviceID); !m.Lost || m.Removed {
		t.Fatalf("im lặng không báo trước: %+v", m)
	}
	_, err := e.owner.Exec(e.ctx, "UPDATE devices SET removable_until = now() + interval '1 day'")
	check(t, err)
	e.store(id, chain.StreamSecurity, func(s *simagent.Spool) { check(t, s.Add("agent.uninstalled", "AGENT", "INFO", 0, map[string]any{})) })
	seen("20 minutes")
	if m := c.machine(id.DeviceID); m.Lost || !m.Removed {
		t.Errorf("máy đã báo gỡ: %+v", m)
	} else if m.RemovableUntil != nil {
		t.Error("gỡ xong mà nút vẫn bật: cài lại sẽ gỡ được mà chủ không cho phép")
	}
	check(t, app.Silent(e.ctx, db.New(e.app), func(uuid.UUID) {}))
	if e.incidents(id.DeviceID) != 0 {
		t.Error("gỡ có báo trước không phải sự cố im lặng")
	}
	seen("0")
	if c.machine(id.DeviceID).Removed {
		t.Error("cài lại và đang chạy thì không còn là đã gỡ")
	}
}
