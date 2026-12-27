package app_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"

	"congty.vn/dlp/server/internal/keys"
)

// TestRustAgent cho đúng code Rust của agent ghi danh, gửi log, mất server giữa chừng rồi gửi bù.
func TestRustAgent(t *testing.T) {
	exe := os.Getenv("DLP_AGENT_TEST")
	if exe == "" {
		t.Skip("cần bản Rust; chạy: python scripts/dev.py agent link")
	}
	e := newEnv(t)
	dir := e.ownKeys()
	admin := e.login("policy_admin")
	_, token := admin.employee(true)
	addr, web := e.target.Addr, strings.TrimPrefix(e.base, "https://")

	releaseKey, err := keys.ReleaseKey(dir)
	check(t, err)
	tokenFile := filepath.Join(t.TempDir(), "token")
	cmd := exec.CommandContext(e.ctx, exe, "--ignored", "--exact", "--nocapture", "uplink::tests::against_real_server")
	cmd.Env = append(os.Environ(), "DLP_ADDR="+addr, "DLP_NAME="+fqdn, "DLP_PIN="+hex.EncodeToString(e.keys.Pins[0]), "DLP_TOKEN="+token,
		"DLP_RELEASE_KEY="+hex.EncodeToString(releaseKey), "DLP_UNINSTALL_FILE="+tokenFile)
	in, err := cmd.StdinPipe()
	check(t, err)
	out, err := cmd.StdoutPipe()
	check(t, err)
	cmd.Stderr = os.Stderr
	check(t, cmd.Start())
	page := e.login("analyst").ws()
	var device string
	foreground := func() (raw string) {
		_ = e.owner.QueryRow(e.ctx, "SELECT device_id::text, foreground::text FROM live_telemetry").Scan(&device, &raw)
		return raw
	}
	var steps []string
	for s := bufio.NewScanner(out); s.Scan(); {
		_, name, ok := strings.Cut(s.Text(), "STEP ")
		if !ok {
			t.Log(s.Text())
			continue
		}
		steps = append(steps, name)
		switch name {
		case "no-user", "user":
			want := map[string]string{"no-user": "Dell Inc.|||16384", "user": `Dell Inc.|CTY\an|Nguyễn Văn An|16384`}[name]
			eventually(t, name, func() bool {
				var got string
				check(t, e.owner.QueryRow(e.ctx, "SELECT concat_ws('|', manufacturer, logon_account, logon_name, hardware ->> 'ram_mb') FROM devices").Scan(&got))
				return got == want
			})
		case "live":
			// Chưa ai xem thì chỉ có tên chương trình; mở trang chi tiết mới thấy tiêu đề.
			eventually(t, "heartbeat thường", func() bool { return strings.Contains(foreground(), "Code.exe") })
			if strings.Contains(foreground(), "truoc-khi-xem") {
				t.Error("tiêu đề cửa sổ rời máy khi chưa ai xem")
			}
			subscribe(t, page, "device:"+device)
			next(t, page, "telemetry", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "truoc-khi-xem") })
			next(t, page, "telemetry", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "cpu_permille") })
		case "live-off":
			next(t, page, "telemetry", func(raw json.RawMessage) bool { return strings.Contains(string(raw), "dang-xem") })
			page.Close(websocket.StatusNormalClosure, "")
			eventually(t, "agent rời chế độ live", func() bool { return !strings.Contains(foreground(), "dang-xem") })
		case "stop-server":
			e.stop()
		case "start-server":
			e.start(addr, web)
		case "lock":
			// Server vừa khởi động lại; phiên đăng nhập nằm trong DB nên vẫn dùng được.
			e.backdate()
			if a, b := admin.save("R-GIT-01", map[string]any{"mode": "enforce"}), admin.publish(100, autoLock); a != 200 || b != 200 {
				t.Fatalf("policy: %d %d", a, b)
			}
			responder := e.login("responder")
			for _, action := range []string{"SOFT_LOCK", "UNLOCK"} {
				l := responder.lock(device, action)
				eventually(t, action, func() bool { return responder.state(l) == "APPLIED" })
			}
			eventually(t, "agent dùng policy mới", func() bool {
				var n int
				check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM audit_logs WHERE event_type = 'agent.policy_applied'").Scan(&n))
				return n == 1
			})
		case "auto-lock":
			eventually(t, "máy tự khóa", func() bool { return e.lockState(device) == "SOFT_LOCKED" })
			// Trạng thái đi bằng kênh lệnh, event đi bằng kênh log: không có thứ tự cố định giữa hai kênh.
			var rule, incident string
			eventually(t, "lần tự khóa vào lịch sử", func() bool {
				err := e.owner.QueryRow(e.ctx, "SELECT ack->'rules'->0->>'rule_id', coalesce(incident_id::text, '') FROM lock_commands WHERE origin = 'agent_local'").Scan(&rule, &incident)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal(err)
				}
				return err == nil
			})
			if rule != "R-GIT-01" || incident == "" {
				t.Errorf("tự khóa: luật %q, sự cố %q", rule, incident)
			}
			responder := e.login("responder")
			l := responder.lock(device, "UNLOCK")
			eventually(t, "mở sau khi tự khóa", func() bool { return responder.state(l) == "APPLIED" })
		case "rotate":
			k1, k2 := dir+"-1", dir+"-2"
			check(t, keys.Rotate(dir, k1, pass, "signing", time.Now()))
			e.useKeys(k1)
			eventually(t, "agent nhận khóa ký mới", func() bool { return e.lag().OldTrust == 0 })
			check(t, keys.RetireOld(k1))
			check(t, keys.Rotate(k1, k2, pass, "ca", time.Now()))
			e.useKeys(k2)
			eventually(t, "agent có chứng chỉ của CA mới", func() bool { l := e.lag(); return l.OldTrust+l.OldCertificate == 0 })
		case "release":
			e.publishRelease(dir, "99.0.0", 100, bytes.Repeat([]byte("dlp"), 1<<20|3)[:3<<20|7])
			var got struct{ Token string }
			if code := admin.call("POST", "/api/v1/devices/"+device+"/uninstall-tokens", map[string]any{"reason": "Máy chuyển sang bộ phận khác"}, &got); code != 200 {
				t.Fatalf("token gỡ: %d", code)
			}
			check(t, os.WriteFile(tokenFile, []byte(got.Token), 0o600))
		case "permit", "forbid":
			on := name == "permit"
			if code := admin.call(map[bool]string{true: "POST", false: "DELETE"}[on], "/api/v1/devices/"+device+"/uninstall-permission", nil, nil); code != 200 && code != 204 {
				t.Fatalf("%s: %d", name, code)
			}
			eventually(t, "máy báo đã nhận: "+name, func() bool {
				var got bool
				check(t, e.owner.QueryRow(e.ctx, "SELECT coalesce((health ->> 'uninstall_allowed')::boolean, false) FROM live_telemetry").Scan(&got))
				return got == on
			})
		case "retire":
			if code := admin.call("POST", "/api/v1/devices/"+device+"/retire", map[string]any{"reason": "Gỡ để cài lại"}, nil); code != 204 {
				t.Fatalf("cho nghỉ: %d", code)
			}
			_, token := admin.employee(true)
			check(t, os.WriteFile(tokenFile, []byte(token), 0o600))
		case "done":
			continue
		}
		_, err := io.WriteString(in, "OK\n")
		check(t, err)
	}
	check(t, cmd.Wait())
	if len(steps) != 14 {
		t.Fatalf("agent dừng giữa chừng: %v", steps)
	}

	// 5.002 event lúc mất server, cộng 6 event của phần khóa: nhận policy, khóa, mở, git push, tự khóa, mở;
	// cộng 4 event của phần xoay khóa: hai bộ khóa, policy ký lại, chứng chỉ mới.
	var security, visits, leaked, beats int
	check(t, e.owner.QueryRow(e.ctx, `SELECT count(*) FILTER (WHERE stream = 'SECURITY'), count(*) FILTER (WHERE stream = 'WEB'),
		count(*) FILTER (WHERE convert_from(payload_raw, 'UTF8') LIKE '%mat-khau-gia%') FROM audit_logs`).Scan(&security, &visits, &leaked))
	check(t, e.owner.QueryRow(e.ctx, "SELECT count(*) FROM devices WHERE last_seen_at IS NOT NULL").Scan(&beats))
	if security != 5012 || visits != 20 || leaked != 0 || beats != 1 {
		t.Fatalf("security=%d web=%d lộ=%d heartbeat=%d", security, visits, leaked, beats)
	}
	if r := e.verify(); len(r.Problems) != 0 {
		t.Fatalf("chuỗi hash: %v", r.Problems)
	}
}
