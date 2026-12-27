// Package keys quản lý thư mục khóa của server.
package keys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"congty.vn/dlp/server/internal/keyfile"
	"congty.vn/dlp/server/internal/pki"
)

const (
	rootKey, rootCert      = "OFFLINE-root.key", "root.crt"
	caKey, caCert          = "ca.key", "ca.crt"
	backupKey, backupCert  = "OFFLINE-ca-backup.key", "ca-backup.crt"
	serverKey, serverCert  = "server.key", "server.crt"
	commandKey             = "command.key"
	nextKey, nextPub       = "OFFLINE-command-backup.key", "command-backup.pub"
	oldCA, oldPub          = "ca-previous.crt", "command-previous.pub"
	releaseKey, releasePub = "OFFLINE-release.key", "release.pub"
	masterKey              = "master-recovery.key"
)

type Set struct {
	CA      pki.CA
	Root    *x509.Certificate
	Server  tls.Certificate
	Pins    [][]byte // đang dùng, dự phòng
	Command keyfile.Signer
	// SigningKeys gồm khóa đang ký, khóa dự phòng và khóa vừa thay (tới khi RetireOld).
	SigningKeys map[string][]byte
	// DeviceCAs là các CA mà chứng chỉ máy trạm còn được chấp nhận; CA đang dùng đứng đầu.
	DeviceCAs []*x509.Certificate
	Master    []byte
	Release   ed25519.PublicKey // kiểm bản cài agent; nil nếu server không giữ file này
}

func writeCert(dir, name string, cert *x509.Certificate) error {
	return os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o644)
}

func readCert(dir, name string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s: không phải PEM", name)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Init tạo toàn bộ khóa mới. File OFFLINE-* phải chuyển khỏi server ngay sau đó.
func Init(dir string, passphrase []byte, name string, dnsNames []string, ips []net.IP, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := func(f string) string { return filepath.Join(dir, f) }

	rk, err := pki.NewKey()
	if err != nil {
		return err
	}
	if err := keyfile.WriteKey(path(rootKey), passphrase, rk); err != nil {
		return err
	}
	root, err := pki.NewRoot(name, rk, now)
	if err != nil {
		return err
	}
	if err := writeCert(dir, rootCert, root); err != nil {
		return err
	}
	for _, ca := range [][3]string{{caKey, caCert, name + " CA 1"}, {backupKey, backupCert, name + " CA 2"}} {
		if err := newCA(dir, passphrase, ca[0], ca[1], ca[2], root, rk, now); err != nil {
			return err
		}
	}
	if err := newSigner(dir, passphrase, commandKey, ""); err != nil {
		return err
	}
	if err := newSigner(dir, passphrase, nextKey, nextPub); err != nil {
		return err
	}
	if err := newSigner(dir, passphrase, releaseKey, releasePub); err != nil {
		return err
	}
	master := make([]byte, 32)
	rand.Read(master)
	if err := keyfile.WriteSecret(path(masterKey), passphrase, master); err != nil {
		return err
	}
	return IssueServer(dir, passphrase, dnsNames, ips)
}

func newCA(dir string, passphrase []byte, keyName, certName, name string, root *x509.Certificate, rootKey crypto.Signer, now time.Time) error {
	k, err := pki.NewKey()
	if err != nil {
		return err
	}
	if err := keyfile.WriteKey(filepath.Join(dir, keyName), passphrase, k); err != nil {
		return err
	}
	cert, err := pki.NewIntermediate(name, k.Public(), root, rootKey, now)
	if err != nil {
		return err
	}
	return writeCert(dir, certName, cert)
}

func newSigner(dir string, passphrase []byte, keyName, pubName string) error {
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := keyfile.WriteKey(filepath.Join(dir, keyName), passphrase, k); err != nil || pubName == "" {
		return err
	}
	return writePub(dir, pubName, pub)
}

func writePub(dir, name string, pub ed25519.PublicKey) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(hex.EncodeToString(pub)+"\n"), 0o644)
}

// ReleaseKey trả khóa công khai kiểm bản cài agent, đưa vào máy trạm lúc cài đặt.
func ReleaseKey(dir string) (ed25519.PublicKey, error) { return readPub(dir, releasePub) }

// readPub trả nil khi không có file.
func readPub(dir, name string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%s: không phải khóa Ed25519 dạng hex", name)
	}
	return pub, nil
}

// IssueServer cấp chứng chỉ server mới (hạn 1 năm). Agent pin CA nên không bị ảnh hưởng.
func IssueServer(dir string, passphrase []byte, dnsNames []string, ips []net.IP) error {
	ca, err := loadCA(dir, passphrase)
	if err != nil {
		return err
	}
	k, err := pki.NewKey()
	if err != nil {
		return err
	}
	cert, err := ca.IssueServer(k.Public(), dnsNames, ips, time.Now())
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, serverKey)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := keyfile.WriteKey(filepath.Join(dir, serverKey), passphrase, k); err != nil {
		return err
	}
	return writeCert(dir, serverCert, cert)
}

func loadCA(dir string, passphrase []byte) (ca pki.CA, err error) {
	if ca.Cert, err = readCert(dir, caCert); err != nil {
		return ca, err
	}
	ca.Key, err = keyfile.ReadKey(filepath.Join(dir, caKey), passphrase)
	return ca, err
}

func Load(dir string, passphrase []byte) (*Set, error) {
	s := &Set{}
	var err error
	if s.CA, err = loadCA(dir, passphrase); err != nil {
		return nil, err
	}
	if s.Root, err = readCert(dir, rootCert); err != nil {
		return nil, err
	}
	backup, err := readCert(dir, backupCert)
	if err != nil {
		return nil, err
	}
	s.Pins = [][]byte{pki.SPKIPin(s.CA.Cert), pki.SPKIPin(backup)}
	leaf, err := readCert(dir, serverCert)
	if err != nil {
		return nil, err
	}
	key, err := keyfile.ReadKey(filepath.Join(dir, serverKey), passphrase)
	if err != nil {
		return nil, err
	}
	s.Server = tls.Certificate{Certificate: [][]byte{leaf.Raw, s.CA.Cert.Raw}, PrivateKey: key, Leaf: leaf}
	if s.Command, err = keyfile.ReadSigner(filepath.Join(dir, commandKey), passphrase); err != nil {
		return nil, err
	}
	s.SigningKeys = map[string][]byte{s.Command.KeyID(): s.Command.Public()}
	for _, name := range []string{nextPub, oldPub} {
		pub, err := readPub(dir, name)
		if err != nil {
			return nil, err
		}
		if pub != nil {
			s.SigningKeys[keyfile.KeyID(pub)] = pub
		}
	}
	s.DeviceCAs = []*x509.Certificate{s.CA.Cert}
	if old, err := readCert(dir, oldCA); err == nil {
		s.DeviceCAs = append(s.DeviceCAs, old)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.Release, err = ReleaseKey(dir); err != nil {
		return nil, err
	}
	s.Master, err = ReadMaster(dir, passphrase)
	return s, err
}

func ReadMaster(dir string, passphrase []byte) ([]byte, error) {
	return keyfile.ReadMaster(filepath.Join(dir, masterKey), passphrase)
}
