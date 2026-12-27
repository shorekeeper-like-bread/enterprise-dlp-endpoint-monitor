package backup

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSealedFile(t *testing.T) {
	master := make([]byte, 32)
	rand.Read(master)
	for _, size := range []int{0, 1, block - 1, block, block + 1, 3*block + 5} {
		plain := make([]byte, size)
		rand.Read(plain)
		var file bytes.Buffer
		s, err := newSealer(master, &file)
		if err != nil {
			t.Fatal(err)
		}
		for rest := plain; len(rest) > 0; { // ghi từng mẩu lẻ như pg_dump
			n := min(len(rest), 7001)
			s.Write(rest[:n])
			rest = rest[n:]
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		sealed := file.Bytes()
		open := func(b, key []byte) ([]byte, error) {
			var out bytes.Buffer
			err := Open(key, bytes.NewReader(b), &out)
			return out.Bytes(), err
		}
		if got, err := open(sealed, master); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("%d byte: mở lại không giống, %v", size, err)
		}
		if size > 64 && bytes.Contains(sealed, plain[:32]) {
			t.Error("còn thấy nội dung gốc trong file")
		}
		if _, err := open(sealed, make([]byte, 32)); err == nil {
			t.Error("sai khóa mà vẫn mở được")
		}
		const head, sealedBlock = len(magic) + 32, block + 16
		bad := map[string][]byte{
			"sửa một byte": append(append([]byte{}, sealed[:len(sealed)-1]...), sealed[len(sealed)-1]^1),
			"nối thêm":     append(append([]byte{}, sealed...), 0),
			"cắt một byte": sealed[:len(sealed)-1],
			"chỉ còn đầu":  sealed[:head],
			"file khác":    []byte("PGDMP" + strings.Repeat("x", 100)),
		}
		if size > 2*block {
			bad["cắt đúng ranh giới khối"] = sealed[:head+2*sealedBlock]
			bad["đảo hai khối"] = bytes.Join([][]byte{sealed[:head], sealed[head+sealedBlock : head+2*sealedBlock], sealed[head : head+sealedBlock], sealed[head+2*sealedBlock:]}, nil)
		}
		for what, b := range bad {
			if _, err := open(b, master); err == nil {
				t.Errorf("%d byte, %s: phải báo lỗi", size, what)
			}
		}
	}
}

func TestPasswordNotOnCommandLine(t *testing.T) {
	c := Config{URL: "postgres://u:bi-mat@h:5432/d?sslmode=require&pool_max_conns=9"}
	address, password, err := c.connection()
	if err != nil || password != "bi-mat" || address != "postgres://u@h:5432/d?sslmode=require" {
		t.Errorf("%q %q %v", address, password, err)
	}
	c.URL = "host=h password=bi-mat"
	if _, _, err := c.connection(); err == nil || strings.Contains(err.Error(), "bi-mat") {
		t.Errorf("dạng khác phải bị từ chối mà không lộ mật khẩu: %v", err)
	}
}

func TestPrune(t *testing.T) {
	c := Config{Dir: t.TempDir()}
	write := func(name string, age time.Duration) {
		p := filepath.Join(c.Dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(p, time.Now().Add(-age), time.Now().Add(-age))
	}
	first := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)
	for i := range keep + 3 {
		write("dlp-"+first.AddDate(0, 0, i).Format(stamp)+".dlpbak", 0)
	}
	strangers := []string{"anh-gia-dinh.jpg", "dlp-cu.dlpbak", "dlp-20200101-000000.dlpbak.txt", "dlp-20990101-000000.dlpbak.tmp"}
	for _, n := range strangers {
		write(n, 0)
	}
	write("dlp-20250101-000000.dlpbak.tmp", 2*stale)
	if err := c.prune(); err != nil {
		t.Fatal(err)
	}
	names, _ := c.list()
	if last, _ := c.Last(); len(names) != keep || !last.Equal(first.AddDate(0, 0, keep+2)) {
		t.Errorf("còn %d bản, mới nhất %v", len(names), last)
	}
	entries, _ := os.ReadDir(c.Dir)
	if len(entries) != keep+len(strangers) {
		t.Errorf("thư mục còn %d file: chỉ được xóa file sao lưu thừa và file dở dang cũ", len(entries))
	}
}
