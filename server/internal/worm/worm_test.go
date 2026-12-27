package worm

import (
	"testing"
	"time"

	"congty.vn/dlp/server/internal/s3test"
)

func TestS3ObjectLock(t *testing.T) {
	fake := s3test.New()
	defer fake.Close()
	c := Config{URL: "s3://log/dlp?endpoint=" + fake.URL, AccessKey: "a", SecretKey: "b", Retention: 400 * 24 * time.Hour}
	if _, err := Open(t.Context(), c); err == nil {
		t.Fatal("bucket không bật Object Lock phải bị từ chối")
	}
	fake.Lock()
	w, err := Open(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	// Lấy tên và nội dung đọc được, kèm dấu có người động vào.
	read := func() map[string]string {
		t.Helper()
		entries, err := w.List(t.Context(), "anchors/")
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, e := range entries {
			body, err := w.Get(t.Context(), e)
			if err != nil {
				t.Fatal(e, err)
			}
			got[e.Name] = string(body)
			if e.Changed {
				got[e.Name] += " (bị động vào)"
			}
		}
		return got
	}
	for _, name := range []string{"anchors/1.json", "anchors/2.json", "anchors/3.json", "anchors/4.json", "khac/5.json"} {
		uri, err := w.Put(t.Context(), name, []byte("gốc"))
		if err != nil || uri != "s3://log/dlp/"+name {
			t.Fatal(uri, err)
		}
	}
	h := fake.Versions("dlp/anchors/1.json")[0].Header
	until, err := time.Parse(time.RFC3339, h.Get("X-Amz-Object-Lock-Retain-Until-Date"))
	if h.Get("X-Amz-Object-Lock-Mode") != "COMPLIANCE" || err != nil || time.Until(until) < 399*24*time.Hour || h.Get("Content-Md5") == "" {
		t.Errorf("thiếu khóa đối tượng: %v", h)
	}

	fake.Add("dlp/anchors/1.json", s3test.Version{Body: []byte("gốc")}) // thư viện gửi lại
	fake.Add("dlp/anchors/2.json", s3test.Version{Body: []byte("giả")})
	fake.Add("dlp/anchors/2.json", s3test.Version{Body: []byte("gốc")}) // rồi đặt lại như cũ
	fake.Add("dlp/anchors/3.json", s3test.Version{Deleted: true})
	fake.Add("dlp/anchors/4.json", s3test.Version{Deleted: true, At: time.Now().Add(401 * 24 * time.Hour)}) // dọn kho sau hạn
	fake.Add("dlp/anchors/6.json", s3test.Version{Deleted: true})
	want := map[string]string{"anchors/1.json": "gốc", "anchors/2.json": "gốc (bị động vào)", "anchors/3.json": "gốc (bị động vào)", "anchors/4.json": "gốc"}
	got := read()
	if len(got) != len(want) {
		t.Errorf("đọc được %v", got)
	}
	for name, body := range want {
		if got[name] != body {
			t.Errorf("%s: %q, cần %q", name, got[name], body)
		}
	}
}

func TestFolderNeverOverwrites(t *testing.T) {
	w := folder(t.TempDir())
	if _, err := w.Put(t.Context(), "a/b.json", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Put(t.Context(), "a/b.json", []byte("2")); err == nil {
		t.Error("ghi đè phải bị từ chối")
	}
	if b, _ := w.Get(t.Context(), Entry{Name: "a/b.json"}); string(b) != "1" {
		t.Errorf("nội dung %q", b)
	}
}
