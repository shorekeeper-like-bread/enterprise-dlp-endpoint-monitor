package keyfile

import (
	"crypto/ed25519"
	"encoding/hex"
	"path/filepath"
	"testing"
)

func TestRoundTripAndTestKeysRejected(t *testing.T) {
	dir, pass := t.TempDir(), []byte("mat-khau-de-test-123")
	_, key, _ := ed25519.GenerateKey(nil)
	path := filepath.Join(dir, "k")
	if err := WriteKey(path, pass, key); err != nil {
		t.Fatal(err)
	}
	if err := WriteKey(path, pass, key); err == nil {
		t.Error("ghi đè khóa phải bị từ chối")
	}
	if s, err := ReadSigner(path, pass); err != nil || !s.Public().Equal(key.Public()) {
		t.Errorf("đọc lại khóa: %v", err)
	}
	if _, err := ReadSigner(path, []byte("sai-mat-khau-hoan-toan")); err == nil {
		t.Error("sai mật khẩu phải bị từ chối")
	}
	if err := WriteKey(filepath.Join(dir, "short"), []byte("ngan"), key); err == nil {
		t.Error("mật khẩu ngắn phải bị từ chối")
	}

	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	rfc, master := filepath.Join(dir, "rfc"), filepath.Join(dir, "master")
	sample := make([]byte, 32)
	for i := range sample {
		sample[i] = byte(i)
	}
	if err := WriteKey(rfc, pass, ed25519.NewKeyFromSeed(seed)); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecret(master, pass, sample); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSigner(rfc, pass); err == nil {
		t.Error("khóa mẫu RFC 8032 phải bị từ chối")
	}
	if _, err := ReadMaster(master, pass); err == nil {
		t.Error("khóa khôi phục mẫu phải bị từ chối")
	}
}
