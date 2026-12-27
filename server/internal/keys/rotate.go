package keys

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"congty.vn/dlp/server/internal/keyfile"
)

// Rotated cho biết lần xoay trước chưa dọn xong.
func (s *Set) Rotated() bool { return len(s.DeviceCAs) > 1 || len(s.SigningKeys) > 2 }

// Rotate đưa khóa dự phòng vào dùng và tạo khóa dự phòng mới. Kết quả là thư mục out; thư mục cũ giữ nguyên
// nên muốn quay lại chỉ cần trỏ DLP_KEY_DIR về chỗ cũ. what là "ca" hoặc "signing".
func Rotate(dir, out string, passphrase []byte, what string, now time.Time) error {
	set, err := Load(dir, passphrase)
	if err != nil {
		return err
	}
	if set.Rotated() {
		return errors.New("lần xoay trước chưa xong, chạy retire-keys trước")
	}
	need := []string{nextKey}
	if what == "ca" {
		need = []string{rootKey, backupKey}
	} else if what != "signing" {
		return errors.New("chỉ xoay được ca hoặc signing")
	}
	for _, name := range need {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("cần %s từ két, chép tạm vào %s: %w", name, dir, err)
		}
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return err
	}
	if err := os.CopyFS(out, os.DirFS(dir)); err != nil {
		return err
	}
	path := func(name string) string { return filepath.Join(out, name) }
	move := func(from, to string) error { return os.Rename(path(from), path(to)) }

	if what == "signing" {
		if err := errors.Join(writePub(out, oldPub, set.Command.Public()), move(nextKey, commandKey)); err != nil {
			return err
		}
		return newSigner(out, passphrase, nextKey, nextPub)
	}
	rk, err := keyfile.ReadKey(path(rootKey), passphrase)
	if err != nil {
		return err
	}
	if err := errors.Join(move(caCert, oldCA), move(backupKey, caKey), move(backupCert, caCert)); err != nil {
		return err
	}
	name := set.Root.Subject.CommonName + " CA " + now.UTC().Format("2006-01-02")
	if err := newCA(out, passphrase, backupKey, backupCert, name, set.Root, rk, now); err != nil {
		return err
	}
	return IssueServer(out, passphrase, set.Server.Leaf.DNSNames, set.Server.Leaf.IPAddresses)
}

// RetireOld bỏ CA và khóa ký vừa thay. Gọi sau khi mọi máy đã theo kịp.
func RetireOld(dir string) error {
	for _, name := range []string{oldCA, oldPub} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
