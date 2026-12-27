package chain

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// RecoveryKey suy ra khóa khôi phục riêng của một máy từ khóa gốc.
func RecoveryKey(master []byte, deviceID string) ([]byte, error) {
	return hkdf.Key(sha256.New, master, []byte("dlp-recovery-v1"), deviceID, 32)
}

// NormalizeChallenge chấp nhận chữ thường, dấu gạch và các ký tự dễ đọc nhầm.
func NormalizeChallenge(s string) (string, error) {
	s = strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1").Replace(strings.ToUpper(s))
	if len(s) != 8 || strings.Trim(s, crockford) != "" {
		return "", errors.New("mã thử thách phải gồm 8 ký tự Crockford Base32")
	}
	return s, nil
}

// UnlockCode trả 50 bit đầu của HMAC dưới dạng 10 ký tự. challenge phải đã chuẩn hóa.
func UnlockCode(recoveryKey []byte, deviceID, challenge string) string {
	mac := hmac.New(sha256.New, recoveryKey)
	mac.Write([]byte("dlp-unlock-v1\n" + deviceID + "\n" + challenge))
	bits := binary.BigEndian.Uint64(mac.Sum(nil)) >> 14
	code := make([]byte, 10)
	for i := len(code) - 1; i >= 0; i-- {
		code[i] = crockford[bits&31]
		bits >>= 5
	}
	return string(code)
}
