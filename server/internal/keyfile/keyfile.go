// Package keyfile lưu khóa bí mật trên đĩa, mã hóa bằng mật khẩu (Argon2id + AES-256-GCM).
package keyfile

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"

	"congty.vn/dlp/server/internal/chain"
)

type file struct {
	Kind       string `json:"kind"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

const (
	kindPKCS8  = "pkcs8"
	kindSecret = "secret"
)

func seal(passphrase, salt []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(argon2.IDKey(passphrase, salt, 3, 64*1024, 4, 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func write(path, kind string, passphrase, plaintext []byte) error {
	if len(passphrase) < 16 {
		return errors.New("DLP_KEY_PASSPHRASE phải dài ít nhất 16 ký tự")
	}
	f := file{Kind: kind, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	rand.Read(f.Salt)
	rand.Read(f.Nonce)
	aead, err := seal(passphrase, f.Salt)
	if err != nil {
		return err
	}
	f.Ciphertext = aead.Seal(nil, f.Nonce, plaintext, []byte(kind))
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	// O_EXCL: ghi đè nhầm khóa CA là mất cả fleet.
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = out.Write(raw)
	return errors.Join(err, out.Sync(), out.Close())
}

func read(path, kind string, passphrase []byte) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Kind != kind || len(f.Nonce) != 12 {
		return nil, fmt.Errorf("%s: không phải khóa loại %s", path, kind)
	}
	aead, err := seal(passphrase, f.Salt)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, f.Nonce, f.Ciphertext, []byte(kind))
	if err != nil {
		return nil, fmt.Errorf("%s: sai mật khẩu hoặc file hỏng", path)
	}
	return plaintext, nil
}

func WriteKey(path string, passphrase []byte, key crypto.Signer) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return write(path, kindPKCS8, passphrase, der)
}

func ReadKey(path string, passphrase []byte) (crypto.Signer, error) {
	der, err := read(path, kindPKCS8, passphrase)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: khóa không ký được", path)
	}
	return signer, nil
}

func WriteSecret(path string, passphrase, secret []byte) error {
	return write(path, kindSecret, passphrase, secret)
}

// ReadMaster đọc MASTER_RECOVERY_KEY, từ chối khóa mẫu trong đặc tả.
func ReadMaster(path string, passphrase []byte) ([]byte, error) {
	secret, err := read(path, kindSecret, passphrase)
	if err != nil {
		return nil, err
	}
	if len(secret) != 32 || hex.EncodeToString(secret) == "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" {
		return nil, fmt.Errorf("%s: khóa khôi phục gốc không hợp lệ hoặc là khóa mẫu", path)
	}
	return secret, nil
}

// Signer ký lệnh và policy. Bản production có thể thay bằng KMS hoặc HSM.
type Signer interface {
	KeyID() string
	Public() ed25519.PublicKey
	Sign(message []byte) ([]byte, error)
}

type ed25519Signer struct{ key ed25519.PrivateKey }

// ReadSigner đọc khóa ký lệnh, từ chối khóa mẫu RFC 8032 trong đặc tả.
func ReadSigner(path string, passphrase []byte) (Signer, error) {
	key, err := ReadKey(path, passphrase)
	if err != nil {
		return nil, err
	}
	ed, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: cần khóa Ed25519", path)
	}
	if hex.EncodeToString(ed.Public().(ed25519.PublicKey)) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		return nil, fmt.Errorf("%s: đây là khóa mẫu, không dùng được", path)
	}
	return ed25519Signer{ed}, nil
}

func KeyID(pub ed25519.PublicKey) string {
	return "cmd-" + hex.EncodeToString(chain.PayloadHash(pub)[:8])
}

func (s ed25519Signer) KeyID() string             { return KeyID(s.Public()) }
func (s ed25519Signer) Public() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }
func (s ed25519Signer) Sign(m []byte) ([]byte, error) {
	return ed25519.Sign(s.key, m), nil
}
