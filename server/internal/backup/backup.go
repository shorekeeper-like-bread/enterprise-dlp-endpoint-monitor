// Package backup chép database ra file mã hóa bằng pg_dump.
//
// File gồm magic, 32 byte salt, rồi các khối AES-256-GCM 64 KiB. Khóa suy từ khóa khôi phục gốc, thứ vốn đã phải
// cất ở nơi niêm phong, nên không thêm khóa nào có thể mất. Số thứ tự và dấu "khối cuối" nằm trong nonce:
// đảo khối, cắt đuôi hay nối thêm đều không mở được.
package backup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	Every = 24 * time.Hour
	keep  = 14

	magic  = "dlp-backup-v1\n"
	block  = 64 << 10
	stamp  = "20060102-150405"
	stale  = 24 * time.Hour // file dở dang cũ hơn mức này là của lần chạy đã chết
	limit  = 4 * time.Hour
	noPass = "PGPASSWORD="
)

var ourFile = regexp.MustCompile(`^dlp-(\d{8}-\d{6})\.dlpbak(\.tmp)?$`)

type Config struct {
	Dir    string
	PgDump string
	URL    string // postgres://…
	Master []byte
}

// FromEnv trả nil nếu chưa đặt DLP_BACKUP_DIR.
func FromEnv(databaseURL string, master []byte) (*Config, error) {
	c := &Config{Dir: os.Getenv("DLP_BACKUP_DIR"), PgDump: os.Getenv("DLP_PG_DUMP"), URL: databaseURL, Master: master}
	if c.Dir == "" {
		return nil, nil
	}
	if c.PgDump == "" {
		c.PgDump = "pg_dump"
	}
	if _, err := exec.LookPath(c.PgDump); err != nil {
		return nil, fmt.Errorf("có DLP_BACKUP_DIR nhưng không chạy được pg_dump, đặt đường dẫn vào DLP_PG_DUMP: %w", err)
	}
	if _, _, err := c.connection(); err != nil {
		return nil, err
	}
	return c, nil
}

// connection tách mật khẩu ra khỏi địa chỉ, vì tham số dòng lệnh thì ai trên máy cũng đọc được.
func (c *Config) connection() (address, password string, err error) {
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", "", errors.New("sao lưu cần địa chỉ database dạng postgres://")
	}
	if u.User != nil {
		password, _ = u.User.Password()
		u.User = url.User(u.User.Username())
	}
	q := u.Query()
	for k := range q {
		if strings.HasPrefix(k, "pool_") { // tham số riêng của pgx
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), password, nil
}

// Last là lúc tạo bản sao lưu mới nhất, giá trị không nếu chưa có bản nào.
func (c *Config) Last() (time.Time, error) {
	names, err := c.list()
	if err != nil || len(names) == 0 {
		return time.Time{}, err
	}
	return time.Parse(stamp, ourFile.FindStringSubmatch(names[len(names)-1])[1])
}

// list trả các bản hoàn chỉnh, cũ trước mới sau.
func (c *Config) list() (names []string, err error) {
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	for _, e := range entries {
		if m := ourFile.FindStringSubmatch(e.Name()); m != nil && m[2] == "" && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	return names, err
}

// Run tạo một bản sao lưu, đọc lại để chắc chắn mở được, rồi mới bỏ bớt bản cũ.
func (c *Config) Run(ctx context.Context) (path string, err error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	address, password, err := c.connection()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return "", err
	}
	path = filepath.Join(c.Dir, "dlp-"+time.Now().UTC().Format(stamp)+".dlpbak")
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(tmp)
		}
	}()

	out, err := newSealer(c.Master, f)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, c.PgDump, "-Fc", "--no-password", "-d", address)
	cmd.Env = append(os.Environ(), noPass+password)
	cmd.Stdout, cmd.Stderr = io.MultiWriter(out, sum), &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("pg_dump: %w: %s", err, bytes.TrimSpace(stderr.Bytes()[:min(stderr.Len(), 2000)]))
	}
	if err := errors.Join(out.Close(), f.Sync()); err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	again := sha256.New()
	if err := Open(c.Master, f, again); err != nil {
		return "", fmt.Errorf("đọc lại bản vừa ghi: %w", err)
	}
	if !bytes.Equal(sum.Sum(nil), again.Sum(nil)) {
		return "", errors.New("bản vừa ghi đọc lại không giống bản gốc")
	}
	if err := errors.Join(f.Close(), os.Rename(tmp, path)); err != nil {
		return "", err
	}
	return path, c.prune()
}

func (c *Config) prune() error {
	names, err := c.list()
	if err != nil {
		return err
	}
	for _, n := range names[:max(0, len(names)-keep)] {
		err = errors.Join(err, os.Remove(filepath.Join(c.Dir, n)))
	}
	left, _ := filepath.Glob(filepath.Join(c.Dir, "dlp-*.dlpbak.tmp"))
	for _, p := range left {
		if i, e := os.Stat(p); e == nil && ourFile.MatchString(i.Name()) && time.Since(i.ModTime()) > stale {
			err = errors.Join(err, os.Remove(p))
		}
	}
	return err
}

func aead(master, salt []byte) (cipher.AEAD, error) {
	if len(master) < 32 {
		return nil, errors.New("thiếu khóa khôi phục gốc")
	}
	key, err := hkdf.Key(sha256.New, master, salt, magic, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonce(n uint64, last bool) []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 3, 12), n)
	if last {
		return append(b, 1)
	}
	return append(b, 0)
}

type sealer struct {
	aead cipher.AEAD
	out  io.Writer
	buf  []byte
	n    uint64
}

func newSealer(master []byte, out io.Writer) (*sealer, error) {
	salt := make([]byte, 32)
	rand.Read(salt)
	a, err := aead(master, salt)
	if err != nil {
		return nil, err
	}
	_, err = out.Write(append([]byte(magic), salt...))
	return &sealer{aead: a, out: out}, err
}

func (s *sealer) flush(b []byte, last bool) error {
	_, err := s.out.Write(s.aead.Seal(nil, nonce(s.n, last), b, nil))
	s.n++
	return err
}

func (s *sealer) Write(p []byte) (int, error) {
	s.buf = append(s.buf, p...)
	// Giữ lại một khối: chỉ lúc đóng mới biết khối nào là cuối.
	for len(s.buf) > block {
		if err := s.flush(s.buf[:block], false); err != nil {
			return 0, err
		}
		s.buf = append(s.buf[:0], s.buf[block:]...)
	}
	return len(p), nil
}

func (s *sealer) Close() error { return s.flush(s.buf, true) }

// Open giải mã một bản sao lưu. Trả lỗi thì phần đã ghi ra out không dùng được.
func Open(master []byte, in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, block+64)
	head := make([]byte, len(magic)+32)
	if _, err := io.ReadFull(r, head); err != nil || string(head[:len(magic)]) != magic {
		return errors.New("không phải file sao lưu của hệ thống này")
	}
	a, err := aead(master, head[len(magic):])
	if err != nil {
		return err
	}
	buf := make([]byte, block+a.Overhead())
	for n := uint64(0); ; n++ {
		size, err := io.ReadFull(r, buf)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return err
		}
		_, end := r.Peek(1)
		last := errors.Is(end, io.EOF)
		plain, err := a.Open(nil, nonce(n, last), buf[:size], nil)
		if err != nil {
			return errors.New("sai khóa, hoặc file sao lưu bị hỏng hay bị sửa")
		}
		if _, err := out.Write(plain); err != nil || last {
			return err
		}
	}
}
