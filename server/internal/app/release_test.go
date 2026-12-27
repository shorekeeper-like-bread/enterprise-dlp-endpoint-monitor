package app_test

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"congty.vn/dlp/server/internal/gen/dlpv1"
	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/policy"
	"congty.vn/dlp/server/internal/release"
	"congty.vn/dlp/server/internal/simagent"
	"congty.vn/dlp/server/internal/store/db"
)

// publishRelease ký bằng khóa phát hành trong thư mục khóa rồi đưa lên như dlpctl làm.
func (e *env) publishRelease(dir, version string, pct int16, pkg []byte) {
	key, err := keyfile.ReadSigner(filepath.Join(dir, "OFFLINE-release.key"), pass)
	check(e.T, err)
	s, err := release.Sign(key, version, pkg)
	check(e.T, err)
	_, err = s.Read(pkg)
	check(e.T, err)
	check(e.T, e.q.InsertRelease(e.ctx, db.InsertReleaseParams{
		Version: version, Manifest: s.Manifest, Signature: s.Signature, KeyID: s.KeyID, Package: pkg, RolloutPct: pct, CreatedBy: policy.System,
	}))
}

func (e *env) offered(conn grpc.ClientConnInterface, have string) string {
	r, err := dlpv1.NewUpdateClient(conn).Check(e.ctx, &dlpv1.CheckUpdateRequest{CurrentVersion: have})
	check(e.T, err)
	return string(r.GetManifest().GetPayload())
}

func TestReleaseRollout(t *testing.T) {
	e := newEnv(t)
	dir := e.ownKeys()
	admin := e.login("policy_admin")
	type box struct {
		id   *simagent.Identity
		conn *grpc.ClientConn
		n    int32
	}
	var boxes []box
	low, high := box{n: 100}, box{n: -1}
	for range 4 {
		id, conn := e.device()
		b := box{id, conn, policy.Bucket(uuid.MustParse(id.DeviceID))}
		boxes = append(boxes, b)
		if b.n < low.n {
			low = b
		}
		if b.n > high.n {
			high = b
		}
	}
	if low.n == high.n {
		t.Skip("bốn máy rơi cùng một nhóm")
	}
	pkg := bytes.Repeat([]byte("msi"), 1<<20)
	e.publishRelease(dir, "0.9.0", 100, []byte("cu"))
	e.publishRelease(dir, "0.10.0", int16(low.n)+1, pkg)
	if got := e.offered(low.conn, "0.9.0"); !bytes.Contains([]byte(got), []byte(`"0.10.0"`)) {
		t.Fatalf("máy trong vòng đầu nhận %q", got)
	}
	if got := e.offered(high.conn, "0.9.0"); got != "" {
		t.Fatalf("máy ngoài vòng nhận %q", got)
	}
	if got := e.offered(low.conn, "0.10.0") + e.offered(low.conn, "1.0.0"); got != "" {
		t.Fatalf("không được mời lại hoặc hạ phiên bản: %q", got)
	}

	fetch := func(b box) ([]byte, error) {
		s, err := dlpv1.NewUpdateClient(b.conn).Download(e.ctx, &dlpv1.DownloadRequest{Version: "0.10.0"})
		check(t, err)
		var got []byte
		for {
			c, err := s.Recv()
			if err == io.EOF {
				return got, nil
			}
			if err != nil {
				return nil, err
			}
			got = append(got, c.Data...)
		}
	}
	got, err := fetch(low)
	check(t, err)
	if !bytes.Equal(got, pkg) {
		t.Fatalf("tải về %d byte, khác bản gốc", len(got))
	}
	_, err = fetch(high)
	wantCode(t, err, codes.NotFound)

	e.store(low.id, "SECURITY", func(s *simagent.Spool) {
		check(t, s.Add("agent.update_failed", "AGENT", "WARNING", 0, map[string]any{"version": "0.10.0"}))
	})
	var list struct {
		Items []struct {
			Version    string
			RolloutPct int `json:"rollout_pct"`
			Failed     int
			Size       int
		}
	}
	if code := admin.call("GET", "/api/v1/releases", nil, &list); code != 200 || len(list.Items) != 2 {
		t.Fatalf("danh sách: %d %+v", code, list)
	}
	if r := list.Items[0]; r.Version != "0.10.0" || r.Failed != 1 || r.Size != len(pkg) {
		t.Fatalf("bản mới nhất: %+v", r)
	}
	why := "Đã chạy ổn ở vòng đầu"
	if code := admin.call("PATCH", "/api/v1/releases/0.10.0", map[string]any{"rollout_pct": 100, "reason": why}, nil); code != 204 {
		t.Fatalf("đổi tỷ lệ: %d", code)
	}
	if e.offered(high.conn, "0.9.0") == "" || e.actions("release.rollout") != 1 {
		t.Fatal("tỷ lệ mới chưa có tác dụng hoặc chưa ghi nhật ký")
	}
	if a, b := admin.call("PATCH", "/api/v1/releases/7.7.7", map[string]any{"rollout_pct": 5, "reason": why}, nil), admin.call("PATCH", "/api/v1/releases/0.10.0", map[string]any{"rollout_pct": 101, "reason": why}, nil); a != 404 || b != 400 {
		t.Fatalf("yêu cầu sai: %d %d", a, b)
	}
}

func TestReleaseSigning(t *testing.T) {
	dir := newEnv(t).ownKeys()
	key, err := keyfile.ReadSigner(filepath.Join(dir, "OFFLINE-release.key"), pass)
	check(t, err)
	if _, err := release.Sign(key, "1.2", nil); err == nil {
		t.Error("phiên bản sai dạng phải bị từ chối")
	}
	s, err := release.Sign(key, "1.2.3", []byte("a"))
	check(t, err)
	if _, err := s.Read([]byte("b")); err == nil {
		t.Error("manifest của file khác phải bị từ chối")
	}
	_, until, err := release.UninstallToken(key, uuid.New(), time.Now().Add(release.UninstallTTL))
	check(t, err)
	if d := time.Until(until); d > time.Hour || d < 59*time.Minute {
		t.Errorf("token sống %v", d)
	}
}
